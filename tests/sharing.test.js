import test from 'node:test';
import assert from 'node:assert/strict';
import {
  fixture, call, activated, login, shareGrant, memberSessionPlan, memberLogin, reject
} from './fixture.js';
import { verify } from '../identity/keys.js';
import { verifyActivation } from '../evidence/archive.js';

test('产权人具名共享把设备、成员与用途准确兑现到首次联合认证', async t => {
  const f = await fixture(t);
  const active = await activated(f, 'share-happy');
  const serial = active.item.identity.serial;
  const members = await call(f, 'admin', 'person-list', { role: 'member' });
  assert.deepEqual(members.people.map(row => row.id).sort(), ['dad', 'mom']);

  const share = await shareGrant(f, { serial, member: 'mom', note: '家庭阅读' });
  assert.equal(share.status, 'active');
  assert.deepEqual(share.scopes, ['registration']);
  assert.equal(share.owner, 'owner');

  // Only the owner may consent; members cannot create grants.
  await reject(() => call(f, 'mom', 'share-create',
    { serial, member: 'dad', scopes: ['registration'] }), 'ROLE_MISMATCH');
  // The owner cannot consent a device they do not own.
  await reject(() => shareGrant(f, { serial: 'missing-device', member: 'mom' }), 'DEVICE_UNKNOWN');
  // One active grant per device+named member; unknown purposes are rejected.
  await reject(() => shareGrant(f, { serial, member: 'mom' }), 'SHARE_ALREADY_ACTIVE');
  await reject(() => shareGrant(f, { serial, member: 'dad', scopes: ['service-status'] }), 'SCOPE_UNKNOWN');
  await reject(() => shareGrant(f, { serial, member: 'mom', scopes: [] }), 'SCOPE_REQUIRED');

  // The member sees only the registration summary, never key/inspection details.
  const summary = await call(f, 'mom', 'device-get', { serial });
  assert.deepEqual(Object.keys(summary).sort(),
    ['activation', 'generation', 'market', 'model', 'owner', 'serial', 'state'].sort());
  assert.equal(summary.owner, 'owner');
  assert.equal(summary.activation, active.activation.certificate.body.id);
  const listed = await call(f, 'mom', 'device-list');
  assert.deepEqual(listed.devices.map(item => item.serial), [serial]);

  // First authentication is the member key plus the device key over the exact binding.
  const token = await memberLogin(f, active, share, 'mom');
  const body = verify(f.authority.publicKey, 'session-certificate', token.certificate);
  assert.equal(body.kind, 'member');
  assert.equal(body.serial, serial);
  assert.equal(body.owner, 'owner');
  assert.equal(body.member, 'mom');
  assert.equal(body.grant, share.id);
  assert.equal(body.scope, 'registration');
  assert.equal(body.generation, 1);
  assert.equal(body.activation, active.activation.certificate.body.id);
  assert.equal(body.expires - body.issued, 300000);

  const read = await call(f, 'mom', 'session-read',
    { certificate: token.certificate, scope: 'registration', request: 'mom-first' });
  assert.equal(read.serial, serial);
  assert.equal(read.data.publicKey, active.item.key.publicKey);
  assert.equal(read.data.inspection, 'inspection-ok');
  assert.equal(read.data.owner, 'owner');

  // The session cannot be widened to after-sales status or used for disposal.
  await reject(() => call(f, 'mom', 'session-read',
    { certificate: token.certificate, scope: 'service-status', request: 'mom-escalate' }), 'SESSION_SCOPE');
  await reject(() => call(f, 'mom', 'service-open', { serial, reason: 'breakdown' }), 'ROLE_MISMATCH');
  await reject(() => call(f, 'mom', 'service-resolve',
    { id: 'whatever', disposition: 'clear', note: 'x' }), 'ROLE_MISMATCH');

  // The grant never reaches another device, even one owned by another customer.
  const other = await activated(f, 'share-other', 'owner2');
  await reject(() => call(f, 'mom', 'member-session-prepare',
    { serial: other.item.identity.serial, scope: 'registration' }), 'SHARE_UNKNOWN');
  await reject(() => call(f, 'mom', 'device-get',
    { serial: other.item.identity.serial }), 'DEVICE_UNKNOWN');
});

test('撤回一位成员区分已取结果与待办授权，且不影响另一成员和产权人会话', async t => {
  const f = await fixture(t);
  const active = await activated(f, 'share-revoke');
  const serial = active.item.identity.serial;

  const ownerToken = await login(f, active, 'registration');
  const ownerReadBefore = await call(f, 'owner', 'session-read',
    { certificate: ownerToken.certificate, scope: 'registration', request: 'owner-before' });
  assert.equal(ownerReadBefore.data.serial, serial);

  const momShare = await shareGrant(f, { serial, member: 'mom', note: 'temporary' });
  const dadShare = await shareGrant(f, { serial, member: 'dad' });
  const momToken = await memberLogin(f, active, momShare, 'mom');
  await call(f, 'mom', 'session-read',
    { certificate: momToken.certificate, scope: 'registration', request: 'mom-got-1' });
  await call(f, 'mom', 'session-read',
    { certificate: momToken.certificate, scope: 'registration', request: 'mom-got-2' });
  const dadToken = await memberLogin(f, active, dadShare, 'dad');
  await call(f, 'dad', 'session-read',
    { certificate: dadToken.certificate, scope: 'registration', request: 'dad-got' });

  // A mom challenge prepared but never completed is a pending authorization.
  const pendingPlan = await memberSessionPlan(f, active, momShare, 'mom');

  const report = await call(f, 'owner', 'share-revoke',
    { id: momShare.id, reason: '家庭安排变化' });
  assert.equal(report.share.status, 'revoked');
  assert.equal(report.share.revokeReason, '家庭安排变化');
  assert.equal(report.alreadyObtained.readCount, 2);
  assert.deepEqual(report.alreadyObtained.reads.map(item => item.request).sort(),
    ['mom-got-1', 'mom-got-2']);
  assert.equal(report.alreadyObtained.reads[0].member, 'mom');
  assert.equal(report.alreadyObtained.reads[0].response.data.inspection, 'inspection-ok');
  assert.equal(report.pendingAuthorization.challenges.length, 1);
  assert.equal(report.pendingAuthorization.challenges[0].id, pendingPlan.challenge);
  assert.equal(report.pendingAuthorization.challenges[0].state, 'waiting_use');
  assert.equal(report.pendingAuthorization.sessions.some(s => s.id === momToken.certificate.body.id), true);
  assert.deepEqual(report.otherActiveShares.map(share => share.member), ['dad']);

  // Revocation is one-shot and only the granting owner may do it.
  await reject(() => call(f, 'dad', 'share-revoke', { id: momShare.id }), 'ROLE_MISMATCH');
  await reject(() => call(f, 'owner2', 'share-revoke', { id: momShare.id }), 'SHARE_UNKNOWN');
  await reject(() => call(f, 'owner', 'share-revoke', { id: momShare.id }), 'SHARE_ALREADY_REVOKED');

  // Mom's live session, pending challenge and fresh preparations are all closed.
  await reject(() => call(f, 'mom', 'session-read',
    { certificate: momToken.certificate, scope: 'registration', request: 'mom-after' }), 'SHARE_REVOKED');
  await reject(() => call(f, 'mom', 'member-session-establish', pendingPlan), 'SHARE_REVOKED');
  await reject(() => call(f, 'mom', 'member-session-prepare',
    { serial, scope: 'registration' }), 'SHARE_REVOKED');
  const momStatus = await call(f, 'mom', 'session-get', { id: momToken.certificate.body.id });
  assert.equal(momStatus.state, 'revoked');

  // Dad's own valid grant keeps working with the existing certificate.
  const dadAfter = await call(f, 'dad', 'session-read',
    { certificate: dadToken.certificate, scope: 'registration', request: 'dad-after-mom' });
  assert.equal(dadAfter.data.serial, serial);
  assert.equal(dadAfter.repeated, false);

  // The owner's existing session remains usable: revocation does not advance
  // the device generation and no new device signature is required.
  const ownerAfter = await call(f, 'owner', 'session-read',
    { certificate: ownerToken.certificate, scope: 'registration', request: 'owner-after-revoke' });
  assert.equal(ownerAfter.data.serial, serial);
  const device = await call(f, 'owner', 'device-get', { serial });
  assert.equal(device.owner, 'owner');
  assert.equal(device.state, 'active');
  assert.equal(device.generation, 1);
  assert.equal(device.activation, active.activation.certificate.body.id);
  const ownerStatus = await call(f, 'owner', 'session-get', { id: ownerToken.certificate.body.id });
  assert.equal(ownerStatus.state, 'current');

  // The buyer can audit exactly what members did and confirm original ownership.
  const activity = await call(f, 'owner', 'share-activity', { serial });
  assert.equal(activity.owner, 'owner');
  const momRequests = activity.reads.filter(row => row.member === 'mom').map(row => row.request);
  assert.deepEqual(momRequests.sort(), ['mom-got-1', 'mom-got-2']);
  assert.ok(activity.reads.some(row => row.member === 'dad' && row.request === 'dad-got'));
  const roster = Object.fromEntries(activity.grants.map(share => [share.member, share.status]));
  assert.equal(roster.mom, 'revoked');
  assert.equal(roster.dad, 'active');

  const archive = await call(f, 'auditor', 'audit-activation', { serial });
  const verified = verifyActivation(archive, f.authority.publicKey, {
    factoryKey: f.keys.factory.publicKey,
    channelKey: f.keys.channel.publicKey,
    ownerKey: f.keys.owner.publicKey
  });
  assert.equal(verified.owner, 'owner');
  assert.equal(verified.status, 'historically_verified');

  const history = await call(f, 'auditor', 'audit-subject', { serial });
  assert.equal(history.events.filter(e => e.kind === 'share.created').length, 2);
  assert.equal(history.events.filter(e => e.kind === 'share.revoked').length, 1);
  assert.equal(history.events.filter(e => e.kind === 'session.read' && e.actor === 'mom').length, 2);

  const integrity = await call(f, 'auditor', 'audit-integrity');
  assert.equal(integrity.status, 'verified');
  assert.equal(integrity.shares, 2);
});

test('售后冻结同时中止产权人与成员当前会话，解除后须重新联合认证', async t => {
  const f = await fixture(t);
  const active = await activated(f, 'share-freeze');
  const serial = active.item.identity.serial;
  const share = await shareGrant(f, { serial, member: 'dad' });
  const ownerToken = await login(f, active, 'registration');
  const dadToken = await memberLogin(f, active, share, 'dad');
  await call(f, 'dad', 'session-read',
    { certificate: dadToken.certificate, scope: 'registration', request: 'dad-before-freeze' });

  // A member challenge prepared but not completed before the freeze stays bound
  // to generation 1 and must not be completable after the algebra advances.
  const stalePlan = await memberSessionPlan(f, active, share, 'dad');

  const frozen = await call(f, 'owner', 'service-open', { serial, reason: '售后检修' });
  assert.equal(frozen.device.state, 'frozen');
  assert.equal(frozen.device.generation, 2);
  await reject(() => call(f, 'owner', 'session-read',
    { certificate: ownerToken.certificate, scope: 'registration', request: 'owner-frozen' }),
    'DEVICE_NOT_ACTIVE');
  await reject(() => call(f, 'dad', 'session-read',
    { certificate: dadToken.certificate, scope: 'registration', request: 'dad-frozen' }),
    'DEVICE_NOT_ACTIVE');
  await reject(() => call(f, 'dad', 'member-session-prepare', { serial, scope: 'registration' }),
    'DEVICE_NOT_ACTIVE');

  await call(f, 'support', 'service-resolve',
    { id: frozen.case.id, disposition: 'clear', note: '检修完成' });
  assert.equal((await call(f, 'owner', 'device-get', { serial })).generation, 3);
  await reject(() => call(f, 'dad', 'member-session-establish', stalePlan), 'SESSION_SCOPE');
  await reject(() => call(f, 'owner', 'session-read',
    { certificate: ownerToken.certificate, scope: 'registration', request: 'owner-after-clear' }),
    'SESSION_SUPERSEDED', 410);
  await reject(() => call(f, 'dad', 'session-read',
    { certificate: dadToken.certificate, scope: 'registration', request: 'dad-after-clear' }),
    'SESSION_SUPERSEDED', 410);

  // The grant itself survived the service algebra; a fresh member joint auth works.
  const dadNew = await memberLogin(f, active, share, 'dad');
  const recovered = await call(f, 'dad', 'session-read',
    { certificate: dadNew.certificate, scope: 'registration', request: 'dad-recovered' });
  assert.equal(recovered.data.serial, serial);
  const ownerNew = await login(f, active, 'registration');
  const ownerRecovered = await call(f, 'owner', 'session-read',
    { certificate: ownerNew.certificate, scope: 'registration', request: 'owner-recovered' });
  assert.equal(ownerRecovered.data.serial, serial);
});

test('管理员停用成员后其会话命令被拒绝，共享记录仍可审计', async t => {
  const f = await fixture(t);
  const active = await activated(f, 'share-disable');
  const share = await shareGrant(f, { serial: active.item.identity.serial, member: 'mom' });
  const token = await memberLogin(f, active, share, 'mom');
  await call(f, 'mom', 'session-read',
    { certificate: token.certificate, scope: 'registration', request: 'before-disable' });
  await call(f, 'admin', 'person-disable', { id: 'mom', reason: 'member account closed' });
  await reject(() => call(f, 'mom', 'session-read',
    { certificate: token.certificate, scope: 'registration', request: 'after-disable' }),
    'PERSON_DISABLED', 403);
  const archived = await call(f, 'auditor', 'session-get', { id: token.certificate.body.id });
  assert.equal(archived.state, 'holder_disabled');
  const activity = await call(f, 'owner', 'share-activity',
    { serial: active.item.identity.serial });
  assert.equal(activity.reads.length, 1);
  assert.equal(activity.grants[0].status, 'active');
});

test('共享授权、成员会话与读件在重启恢复后仍然有效且通过完整性复核', async t => {
  const f = await fixture(t);
  const active = await activated(f, 'share-restart');
  const serial = active.item.identity.serial;
  const share = await shareGrant(f, { serial, member: 'mom' });
  const token = await memberLogin(f, active, share, 'mom');
  await call(f, 'mom', 'session-read',
    { certificate: token.certificate, scope: 'registration', request: 'before-restart' });

  await f.reopen();
  const after = await call(f, 'mom', 'session-read',
    { certificate: token.certificate, scope: 'registration', request: 'after-restart' });
  assert.equal(after.data.serial, serial);
  assert.equal(after.repeated, false);
  const retry = await call(f, 'mom', 'session-read',
    { certificate: token.certificate, scope: 'registration', request: 'before-restart' });
  assert.equal(retry.repeated, true);
  const activity = await call(f, 'owner', 'share-activity', { serial });
  assert.equal(activity.readCount, 2);
  const integrity = await call(f, 'auditor', 'audit-integrity');
  assert.equal(integrity.status, 'verified');
  assert.equal(integrity.shares, 1);
  assert.equal(integrity.sessions, 1);
});

test('撤回后可对同一具名成员重新授予，新旧授权与会话彼此隔离', async t => {
  const f = await fixture(t);
  const active = await activated(f, 'share-regant');
  const serial = active.item.identity.serial;
  const first = await shareGrant(f, { serial, member: 'mom' });
  const oldToken = await memberLogin(f, active, first, 'mom');
  await call(f, 'mom', 'session-read',
    { certificate: oldToken.certificate, scope: 'registration', request: 'old-grant-read' });
  const revoked = await call(f, 'owner', 'share-revoke', { id: first.id });
  assert.equal(revoked.share.status, 'revoked');

  // The member's own share-list shows the historical grant; the owner roster too.
  const mine = await call(f, 'mom', 'share-list');
  assert.deepEqual(mine.shares.map(s => s.id), [first.id]);
  assert.equal(mine.shares[0].status, 'revoked');
  const ownerList = await call(f, 'owner', 'share-list', { serial });
  assert.equal(ownerList.shares.length, 1);

  // A fresh grant for the same named member is allowed (partial unique index).
  const second = await shareGrant(f, { serial, member: 'mom' });
  assert.notEqual(second.id, first.id);
  assert.equal(second.status, 'active');
  const newToken = await memberLogin(f, active, second, 'mom');
  const newRead = await call(f, 'mom', 'session-read',
    { certificate: newToken.certificate, scope: 'registration', request: 'new-grant-read' });
  assert.equal(newRead.data.serial, serial);
  const newCert = verify(f.authority.publicKey, 'session-certificate', newToken.certificate);
  assert.equal(newCert.grant, second.id);

  // The old certificate stays dead because its original grant was revoked.
  await reject(() => call(f, 'mom', 'session-read',
    { certificate: oldToken.certificate, scope: 'registration', request: 'old-token-again' }),
    'SHARE_REVOKED');

  // Revoking the new grant closes only the new session; history remains auditable.
  await call(f, 'owner', 'share-revoke', { id: second.id });
  await reject(() => call(f, 'mom', 'session-read',
    { certificate: newToken.certificate, scope: 'registration', request: 'new-token-after' }),
    'SHARE_REVOKED');
  const activity = await call(f, 'owner', 'share-activity', { serial });
  assert.equal(activity.grants.length, 2);
  assert.deepEqual(activity.reads.map(r => r.request).sort(), ['new-grant-read', 'old-grant-read']);
  const integrity = await call(f, 'auditor', 'audit-integrity');
  assert.equal(integrity.status, 'verified');
  assert.equal(integrity.shares, 2);
  assert.equal(integrity.sessions, 2);
});
