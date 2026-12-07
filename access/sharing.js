import { canonical, fields, identifier, integer, randomId, requireThat, sha, text } from '../identity/format.js';
import { device } from '../identity/devices.js';
import { person } from '../identity/people.js';
import { consume, getChallenge, issueChallenge } from '../identity/challenges.js';
import { sign, verifyBinding } from '../identity/keys.js';
import { append } from '../evidence/ledger.js';

// Household members may only read the registration record (summary + detailed
// registration materials). They never receive service-status or disposal powers.
export const SHARE_SCOPES = Object.freeze(['registration']);
const SESSION_LIFETIME_MS = 300000;
const REVOKE_REASON_MAX = 200;

function shareRow(ctx, id) {
  identifier(id, 'SHARE');
  const row = ctx.db.get('SELECT * FROM shares WHERE id=?', id);
  requireThat(row, 404, 'SHARE_UNKNOWN');
  return row;
}

export function shareView(row) {
  const scopes = JSON.parse(row.scopes);
  return {
    id: row.id, serial: row.serial, owner: row.owner, member: row.member, scopes,
    note: row.note, createdAt: row.created_at,
    revokedAt: row.revoked_at, revokeReason: row.revoke_reason, revokedBy: row.revoked_by,
    status: row.revoked_at !== null ? 'revoked' : 'active'
  };
}

// Current grant for a named member on a device. The partial unique index
// guarantees at most one live grant per (serial,member); rowid order gives
// insertion order even when several rows share the same millisecond timestamp.
function currentGrant(ctx, memberId, serial) {
  identifier(serial, 'SERIAL');
  const active = ctx.db.get(
    `SELECT * FROM shares WHERE serial=? AND member=? AND revoked_at IS NULL
     ORDER BY rowid DESC LIMIT 1`, serial, memberId);
  if (active) return active;
  const latest = ctx.db.get(
    'SELECT * FROM shares WHERE serial=? AND member=? ORDER BY rowid DESC LIMIT 1',
    serial, memberId);
  requireThat(latest, 404, 'SHARE_UNKNOWN');
  // No live row exists above; an existing latest row is therefore revoked.
  requireThat(latest.revoked_at === null, 403, 'SHARE_REVOKED');
  return latest;
}

function memberBinding(grant, item, scope) {
  // The exact consented triple plus the current device algebra. Every field is
  // bound into the session challenge and both signatures, so the member's first
  // authentication can only兑现 this grant for this device and purpose.
  return {
    serial: item.serial, owner: item.owner, member: grant.member, grant: grant.id,
    generation: item.generation, activation: item.activation, scope
  };
}

function assertScopeGranted(grant, scope) {
  requireThat(SHARE_SCOPES.includes(scope), 422, 'SCOPE_UNKNOWN');
  requireThat(JSON.parse(grant.scopes).includes(scope), 403, 'SHARE_SCOPE_NOT_GRANTED');
}

export function createShare(ctx, actor, input, at) {
  fields(input, ['serial', 'member', 'scopes'], ['note']);
  requireThat(actor.role === 'owner', 403, 'ROLE_MISMATCH');
  identifier(input.serial, 'SERIAL');
  identifier(input.member, 'MEMBER');
  const item = device(ctx, input.serial);
  requireThat(item.owner === actor.id, 404, 'DEVICE_UNKNOWN');
  requireThat(item.state === 'active', 409, 'DEVICE_NOT_ACTIVE');
  const member = person(ctx, input.member, ['member']);
  requireThat(Array.isArray(input.scopes) && input.scopes.length > 0, 422, 'SCOPE_REQUIRED');
  const scopes = [...new Set(input.scopes)];
  for (const scope of scopes) {
    requireThat(typeof scope === 'string' && SHARE_SCOPES.includes(scope), 422, 'SCOPE_UNKNOWN');
  }
  let note = null;
  if (Object.hasOwn(input, 'note')) note = text(input.note, 'NOTE', 120);
  const active = ctx.db.get('SELECT id FROM shares WHERE serial=? AND member=? AND revoked_at IS NULL',
    item.serial, member.id);
  requireThat(!active, 409, 'SHARE_ALREADY_ACTIVE');
  const id = randomId();
  ctx.db.run(`INSERT INTO shares(id,serial,owner,member,scopes,note,created_at)
    VALUES (?,?,?,?,?,?,?)`, id, item.serial, actor.id, member.id, canonical(scopes), note, at);
  append(ctx, actor.id, 'share.created', item.serial,
    { share: id, member: member.id, scopes, generation: item.generation, note }, at);
  return shareView(shareRow(ctx, id));
}

export function shareGet(ctx, actor, input) {
  fields(input, ['id']);
  const row = shareRow(ctx, input.id);
  requireThat(actor.id === row.owner || actor.id === row.member ||
    ['admin', 'auditor'].includes(actor.role), 404, 'SHARE_UNKNOWN');
  return shareView(row);
}

export function listShares(ctx, actor, input) {
  fields(input, [], ['after', 'limit', 'serial', 'member']);
  const after = input.after ?? '';
  if (after !== '') identifier(after, 'AFTER');
  const limit = integer(input.limit ?? 50, 'LIMIT', 1, 100);
  const serial = input.serial ?? null;
  if (serial !== null) identifier(serial, 'SERIAL');
  const member = input.member ?? null;
  if (member !== null) identifier(member, 'MEMBER');
  let condition = 'id>? AND (? IS NULL OR serial=?) AND (? IS NULL OR member=?)';
  const params = [after, serial, serial, member, member];
  if (actor.role === 'owner') {
    condition += ' AND owner=?';
    params.push(actor.id);
  } else if (actor.role === 'member') {
    condition += ' AND member=?';
    params.push(actor.id);
  } else {
    requireThat(['admin', 'auditor'].includes(actor.role), 403, 'ROLE_MISMATCH');
  }
  const rows = ctx.db.all(`SELECT * FROM shares WHERE ${condition} ORDER BY id LIMIT ?`,
    ...params, limit + 1);
  return {
    shares: rows.slice(0, limit).map(row => shareView(row)),
    next: rows.length > limit ? rows[limit - 1].id : null
  };
}

// Revoke exactly one named member's grant. The report separates results the
// member already obtained (persisted reads) from authorizations still waiting
// to be used (unconsumed session challenges and live certificates), and kills
// the latter. Device generation and the owner's own sessions are untouched.
export function revokeShare(ctx, actor, input, at) {
  fields(input, ['id'], ['reason']);
  requireThat(actor.role === 'owner', 403, 'ROLE_MISMATCH');
  const row = shareRow(ctx, input.id);
  requireThat(row.owner === actor.id, 404, 'SHARE_UNKNOWN');
  requireThat(row.revoked_at === null, 409, 'SHARE_ALREADY_REVOKED');
  const reason = Object.hasOwn(input, 'reason')
    ? text(input.reason, 'REASON', REVOKE_REASON_MAX) : 'owner revoked household sharing';
  ctx.db.run('UPDATE shares SET revoked_at=?, revoke_reason=?, revoked_by=? WHERE id=?',
    at, reason, actor.id, row.id);

  // Live / issued member sessions under this grant are marked revoked.
  const sessionRows = ctx.db.all('SELECT * FROM sessions WHERE grant=? ORDER BY id', row.id);
  const revokedSessions = [];
  for (const session of sessionRows) {
    ctx.db.run('UPDATE sessions SET revoked_at=? WHERE id=? AND revoked_at IS NULL', at, session.id);
    let state = 'revoked';
    if (session.expires <= at) state = 'expired';
    revokedSessions.push({
      id: session.id, member: row.member, scope: session.scope, generation: session.generation,
      issued: session.issued, expires: session.expires, state,
      certificate: JSON.parse(session.certificate)
    });
  }

  // Unconsumed session challenges bound to this grant are cancelled so the
  // pending joint authentication can never be completed after revocation.
  const pendingChallenges = [];
  const unused = ctx.db.all(
    `SELECT * FROM challenges WHERE purpose='session' AND actor=? AND subject=? AND used_at IS NULL
     ORDER BY issued,id`, row.member, row.serial);
  for (const challenge of unused) {
    let binding = null;
    try { binding = JSON.parse(challenge.binding); } catch { binding = null; }
    if (!binding || binding.grant !== row.id) continue;
    const waiting = at < challenge.expires;
    ctx.db.run('UPDATE challenges SET used_at=?, proof_hash=? WHERE id=? AND used_at IS NULL',
      at, sha({ revokedShare: row.id, revokedBy: actor.id, at, reason }), challenge.id);
    pendingChallenges.push({
      id: challenge.id, scope: binding.scope, generation: binding.generation,
      issued: challenge.issued, expires: challenge.expires,
      state: waiting ? 'waiting_use' : 'expired_unused'
    });
  }

  // Results already delivered to the member remain as historical records and
  // are handed back to the owner for verification; revocation never erases them.
  const reads = [];
  for (const session of sessionRows) {
    const records = ctx.db.all(
      'SELECT * FROM access_reads WHERE session=? ORDER BY requested_at,request', session.id);
    for (const record of records) {
      reads.push({
        member: row.member, serial: row.serial, grant: row.id, session: session.id,
        scope: session.scope, request: record.request, requestedAt: record.requested_at,
        response: JSON.parse(record.response)
      });
    }
  }

  const otherActiveShares = ctx.db.all(
    'SELECT * FROM shares WHERE serial=? AND revoked_at IS NULL AND id<>? ORDER BY created_at,id',
    row.serial, row.id).map(other => shareView(other));

  append(ctx, actor.id, 'share.revoked', row.serial, {
    share: row.id, member: row.member, reason,
    priorReadCount: reads.length, revokedSessionCount: sessionRows.length,
    cancelledChallengeIds: pendingChallenges.map(item => item.id)
  }, at);

  return {
    share: shareView(shareRow(ctx, row.id)),
    alreadyObtained: { readCount: reads.length, reads },
    pendingAuthorization: { challenges: pendingChallenges, sessions: revokedSessions },
    otherActiveShares
  };
}

// Buyer-facing verification of everything named members actually did under the
// owner's grants, plus the current grant roster.
export function shareActivity(ctx, actor, input) {
  fields(input, [], ['serial', 'member']);
  requireThat(actor.role === 'owner', 403, 'ROLE_MISMATCH');
  let serial = input.serial ?? null;
  if (serial !== null) {
    identifier(serial, 'SERIAL');
    const item = device(ctx, serial);
    requireThat(item.owner === actor.id, 404, 'DEVICE_UNKNOWN');
  }
  let member = input.member ?? null;
  if (member !== null) identifier(member, 'MEMBER');
  const grants = ctx.db.all(
    `SELECT * FROM shares WHERE owner=? AND (? IS NULL OR serial=?) AND (? IS NULL OR member=?)
     ORDER BY created_at,id`, actor.id, serial, serial, member, member);
  const grantIds = grants.map(grant => grant.id);
  let sessions = [];
  let reads = [];
  if (grantIds.length > 0) {
    const placeholders = grantIds.map(() => '?').join(',');
    sessions = ctx.db.all(
      `SELECT * FROM sessions WHERE grant IN (${placeholders}) ORDER BY issued,id`, ...grantIds)
      .map(row => ({
        id: row.id, serial: row.serial, member: row.grantee, grant: row.grant, scope: row.scope,
        generation: row.generation, issued: row.issued, expires: row.expires,
        revokedAt: row.revoked_at
      }));
    reads = ctx.db.all(
      `SELECT ar.session AS session, ar.request AS request, ar.requested_at AS requested_at,
         ar.response AS response, s.serial AS serial, s.scope AS scope,
         s.grantee AS member, s.grant AS grant
       FROM access_reads ar JOIN sessions s ON s.id=ar.session
       WHERE s.grant IN (${placeholders})
       ORDER BY ar.requested_at, ar.session, ar.request`, ...grantIds)
      .map(row => ({
        member: row.member, serial: row.serial, grant: row.grant, session: row.session,
        scope: row.scope, request: row.request, requestedAt: row.requested_at,
        response: JSON.parse(row.response)
      }));
  }
  return {
    owner: actor.id,
    grants: grants.map(row => shareView(row)),
    sessions,
    reads,
    readCount: reads.length
  };
}

export function beginMemberSession(ctx, actor, input, at) {
  fields(input, ['serial', 'scope']);
  requireThat(actor.role === 'member', 403, 'ROLE_MISMATCH');
  const grant = currentGrant(ctx, actor.id, input.serial);
  assertScopeGranted(grant, input.scope);
  const item = device(ctx, input.serial);
  requireThat(item.owner === grant.owner, 500, 'SHARE_OWNER_MISMATCH');
  requireThat(item.state === 'active', 409, 'DEVICE_NOT_ACTIVE');
  return issueChallenge(ctx, 'session', item.serial, actor.id, memberBinding(grant, item, input.scope), at);
}

export function establishMemberSession(ctx, actor, input, at) {
  fields(input, ['serial', 'scope', 'challenge', 'memberProof', 'deviceProof']);
  requireThat(actor.role === 'member', 403, 'ROLE_MISMATCH');
  const grant = currentGrant(ctx, actor.id, input.serial);
  assertScopeGranted(grant, input.scope);
  const item = device(ctx, input.serial);
  requireThat(item.owner === grant.owner, 409, 'OWNERSHIP_CHANGED');
  requireThat(item.state === 'active', 409, 'DEVICE_NOT_ACTIVE');
  const challenge = getChallenge(ctx, input.challenge, 'session', at);
  const binding = memberBinding(grant, item, input.scope);
  requireThat(challenge.subject === item.serial && challenge.actor === actor.id &&
    canonical(challenge.binding) === canonical(binding), 403, 'SESSION_SCOPE');
  verifyBinding(actor.public_key, 'member-session', input.memberProof, challenge);
  verifyBinding(item.public_key, 'device-session', input.deviceProof, challenge);
  const id = randomId();
  const issued = at;
  const expires = at + SESSION_LIFETIME_MS;
  const cert = sign(ctx.authority, 'session-certificate', {
    id, kind: 'member', ...binding, issued, expires, challenge: challenge.id,
    memberProof: sha(input.memberProof), deviceProof: sha(input.deviceProof)
  });
  ctx.db.run(`INSERT INTO sessions(id,serial,owner,challenge,generation,issued,expires,scope,
      certificate,owner_proof,device_proof,kind,grantee,grant,revoked_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)`,
    id, item.serial, item.owner, challenge.id, item.generation, issued, expires, input.scope,
    canonical(cert), canonical(input.memberProof), canonical(input.deviceProof),
    'member', actor.id, grant.id);
  // The shared owner_proof/device_proof columns keep the stored proof layout;
  // for member sessions owner_proof holds the named member's proof and the
  // member-session context is verified separately by the integrity auditor.
  consume(ctx, challenge, [input.memberProof, input.deviceProof], at);
  append(ctx, actor.id, 'member.session.issued', item.serial, {
    session: id, grant: grant.id, member: actor.id, scope: input.scope,
    certificate: sha(cert), generation: item.generation, expires
  }, at);
  return { certificate: cert };
}
