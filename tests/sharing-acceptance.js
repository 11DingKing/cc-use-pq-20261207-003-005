// 家庭储能共享办理实办脚本（npm run sharing）。
// 使用项目真实 HTTP 接口、真实 Ed25519 签名与持久化 SQLite：
// 完整交付/认领 -> 购买者为具名家庭成员开通限定 registration 的共享 ->
// 成员凭本人密钥与设备证明完成联合认证并读件 -> 撤回其中一位成员 ->
// 核对已取结果/待办授权、另一成员与产权人会话的存续 -> 售后冻结对两类会话的影响。
import assert from 'node:assert/strict';
import {
  fixture, call, activated, login, shareGrant, memberSessionPlan, memberLogin
} from './fixture.js';
import { verify } from '../identity/keys.js';
import { verifyActivation } from '../evidence/archive.js';

const f = await fixture();
const log = [];
function record(step, detail) {
  log.push({ step, ...detail });
  console.log('✓', step, detail.note ?? '');
}
async function expectCode(action, code) {
  try {
    await action();
    throw new assert.AssertionError({ message: `expected ${code} but action succeeded` });
  } catch (error) {
    if (error instanceof assert.AssertionError) throw error;
    assert.equal(error.code, code, `expected ${code}, got ${error.code}: ${error.message}`);
    return error.code;
  }
}

const report = { scenario: 'household-sharing-pq-20261207-003-005', steps: log };

try {
  const serial = 'home-share-01';

  // ── 0. 设备经项目既有链路正式交付并由购买者 owner 认领 ──────────────────────
  const active = await activated(f, serial, 'owner');
  assert.equal(active.activation.device.state, 'active');
  assert.equal(active.activation.device.owner, 'owner');
  const activationId = active.activation.certificate.body.id;
  record('设备完成出厂、质检、货批、渠道验收与购买者双签认领',
    { serial, activation: activationId, owner: 'owner' });

  // 购买者在开通共享之前就持有自己的五分钟注册会话（撤回共享后应继续可用）。
  const ownerToken = await login(f, active, 'registration');
  const ownerBaseline = await call(f, 'owner', 'session-read',
    { certificate: ownerToken.certificate, scope: 'registration', request: 'owner-baseline' });
  assert.equal(ownerBaseline.data.inspection, 'inspection-ok');
  record('购买者已取得产权人注册会话并读过详细登记', { request: 'owner-baseline' });

  // 管理员按项目真实人员登记机制录入两名具名家庭成员（各自独立密钥）。
  const directory = await call(f, 'admin', 'person-list', { role: 'member' });
  assert.deepEqual(directory.people.map(p => p.id).sort(), ['dad', 'mom']);
  record('管理员登记具名家庭成员 mom、dad（role=member）',
    { members: directory.people.map(p => ({ id: p.id, publicKey: p.publicKey.slice(0, 16) + '…' })) });

  // ── 1. 产权人分别同意：同一台设备、具名成员、唯一用途 registration ───────────
  const momShare = await shareGrant(f, { serial, member: 'mom', note: '家庭读取登记资料' });
  const dadShare = await shareGrant(f, { serial, member: 'dad' });
  assert.equal(momShare.status, 'active');
  assert.deepEqual(momShare.scopes, ['registration']);
  assert.equal(dadShare.id !== momShare.id, true);
  record('购买者为 mom、dad 各创建一条具名共享授权（用途仅 registration）',
    { momGrant: momShare.id, dadGrant: dadShare.id });

  // 越权与边界在办理时即被拒绝。
  assert.equal(await expectCode(() => call(f, 'mom', 'share-create',
    { serial, member: 'dad', scopes: ['registration'] }), 'ROLE_MISMATCH'), 'ROLE_MISMATCH');
  assert.equal(await expectCode(() => shareGrant(f, { serial, member: 'mom' }), 'SHARE_ALREADY_ACTIVE'),
    'SHARE_ALREADY_ACTIVE');
  assert.equal(await expectCode(() => shareGrant(f, { serial, member: 'dad', scopes: ['service-status'] }),
    'SCOPE_UNKNOWN'), 'SCOPE_UNKNOWN');
  assert.equal(await expectCode(() => shareGrant(f, { serial: 'never-owned', member: 'mom' }),
    'DEVICE_UNKNOWN'), 'DEVICE_UNKNOWN');
  record('非产权人建共享、重复授权、越权用途、非自有设备均被拒绝', {});

  // ── 2. mom 亲自完成“成员密钥 + 设备证明”联合认证并读取摘要与详细资料 ────────
  const momToken = await memberLogin(f, active, momShare, 'mom');
  const momCert = verify(f.authority.publicKey, 'session-certificate', momToken.certificate);
  assert.equal(momCert.kind, 'member');
  assert.deepEqual(
    { serial: momCert.serial, owner: momCert.owner, member: momCert.member, grant: momCert.grant,
      scope: momCert.scope, generation: momCert.generation, activation: momCert.activation },
    { serial, owner: 'owner', member: 'mom', grant: momShare.id, scope: 'registration',
      generation: 1, activation: activationId });
  const momSummary = await call(f, 'mom', 'device-get', { serial });
  assert.deepEqual(Object.keys(momSummary).sort(),
    ['activation', 'generation', 'market', 'model', 'owner', 'serial', 'state'].sort());
  assert.equal(Object.hasOwn(momSummary, 'publicKey'), false);
  assert.equal(Object.hasOwn(momSummary, 'inspection'), false);
  const momRead1 = await call(f, 'mom', 'session-read',
    { certificate: momToken.certificate, scope: 'registration', request: 'mom-registration-1' });
  const momRead2 = await call(f, 'mom', 'session-read',
    { certificate: momToken.certificate, scope: 'registration', request: 'mom-registration-2' });
  assert.equal(momRead1.data.serial, serial);
  assert.equal(momRead1.data.publicKey, active.item.key.publicKey);
  assert.equal(momRead1.data.inspection, 'inspection-ok');
  assert.equal(momRead2.repeated, false);
  assert.equal(momRead2.observedAt, momRead1.observedAt); // fixture clock is fixed unless advanced
  record('mom 首次联合认证准确兑现 grant 三元组，读到登记摘要与详细注册资料',
    { certificate: momToken.certificate.body.id, requests: ['mom-registration-1', 'mom-registration-2'],
      inspection: momRead1.data.inspection });

  // 成员会话不得扩大到售后状态/处置，也不得触及其他设备。
  assert.equal(await expectCode(() => call(f, 'mom', 'session-read',
    { certificate: momToken.certificate, scope: 'service-status', request: 'mom-escalate' }),
    'SESSION_SCOPE'), 'SESSION_SCOPE');
  assert.equal(await expectCode(() => call(f, 'mom', 'service-open',
    { serial, reason: '我要报修' }), 'ROLE_MISMATCH'), 'ROLE_MISMATCH');
  assert.equal(await expectCode(() => call(f, 'mom', 'service-resolve',
    { id: 'case-x', disposition: 'retire', note: '处置' }), 'ROLE_MISMATCH'), 'ROLE_MISMATCH');
  const other = await activated(f, 'home-other', 'owner2');
  assert.equal(await expectCode(() => call(f, 'mom', 'member-session-prepare',
    { serial: other.item.identity.serial, scope: 'registration' }), 'SHARE_UNKNOWN'), 'SHARE_UNKNOWN');
  record('mom 尝试售后用途/报修处置/其他设备均被拒绝，会话未扩大', {});

  // ── 3. dad 凭自己的有效授权独立完成认证与读件 ───────────────────────────────
  const dadToken = await memberLogin(f, active, dadShare, 'dad');
  const dadRead1 = await call(f, 'dad', 'session-read',
    { certificate: dadToken.certificate, scope: 'registration', request: 'dad-registration-1' });
  assert.equal(dadRead1.data.serial, serial);
  record('dad 凭自己的 grant 独立联合认证并读件',
    { certificate: dadToken.certificate.body.id, request: 'dad-registration-1' });

  // mom 另有一份已准备、尚未完成联合认证的挑战（“还在等待使用的授权”）。
  const momPendingPlan = await memberSessionPlan(f, active, momShare, 'mom');
  record('mom 存在一份待完成的联合认证挑战（尚未提交证明）',
    { challenge: momPendingPlan.challenge });

  // ── 4. 购买者只撤回 mom 的共享资格；办理结果区分已取结果与待办授权 ───────────
  const revocation = await call(f, 'owner', 'share-revoke',
    { id: momShare.id, reason: '家庭成员资格调整，停止共享' });
  assert.equal(revocation.share.status, 'revoked');
  assert.equal(revocation.share.revokedBy, 'owner');
  assert.equal(revocation.alreadyObtained.readCount, 2);
  assert.deepEqual(
    revocation.alreadyObtained.reads.map(r => r.request).sort(),
    ['mom-registration-1', 'mom-registration-2']);
  assert.equal(revocation.alreadyObtained.reads[0].response.data.inspection, 'inspection-ok');
  assert.equal(revocation.pendingAuthorization.challenges.length, 1);
  assert.equal(revocation.pendingAuthorization.challenges[0].id, momPendingPlan.challenge);
  assert.equal(revocation.pendingAuthorization.challenges[0].state, 'waiting_use');
  assert.ok(revocation.pendingAuthorization.sessions.some(
    s => s.id === momToken.certificate.body.id && s.state === 'revoked'));
  assert.deepEqual(revocation.otherActiveShares.map(s => s.member), ['dad']);
  report.revocation = {
    grant: momShare.id,
    priorResults: revocation.alreadyObtained.reads.map(r => ({
      member: r.member, request: r.request, requestedAt: r.requestedAt,
      scope: r.scope, session: r.session })),
    pendingChallenges: revocation.pendingAuthorization.challenges,
    revokedSessions: revocation.pendingAuthorization.sessions.map(s => ({ id: s.id, state: s.state })),
    otherActiveMembers: revocation.otherActiveShares.map(s => s.member)
  };
  record('撤回 mom 共享：交还 2 条已取读件记录，注销 1 个待用挑战与 1 个现行会话；dad 授权保留',
    { priorReadCount: 2, cancelledChallenge: momPendingPlan.challenge });

  // 撤回后 mom 的一切使用路径立即关闭。
  assert.equal(await expectCode(() => call(f, 'mom', 'session-read',
    { certificate: momToken.certificate, scope: 'registration', request: 'mom-after-revoke' }),
    'SHARE_REVOKED'), 'SHARE_REVOKED');
  assert.equal(await expectCode(() => call(f, 'mom', 'member-session-establish', momPendingPlan),
    'SHARE_REVOKED'), 'SHARE_REVOKED');
  assert.equal(await expectCode(() => call(f, 'mom', 'member-session-prepare',
    { serial, scope: 'registration' }), 'SHARE_REVOKED'), 'SHARE_REVOKED');
  assert.equal(await expectCode(() => call(f, 'owner', 'share-revoke', { id: momShare.id }),
    'SHARE_ALREADY_REVOKED'), 'SHARE_ALREADY_REVOKED');
  const momStatus = await call(f, 'mom', 'session-get', { id: momToken.certificate.body.id });
  assert.equal(momStatus.state, 'revoked');
  record('mom 旧会话、待完成挑战、新准备均被拒，session-get 状态为 revoked', {});

  // ── 5. 其他成员能否继续取决于其自己的有效授权：dad 原会话继续可读 ─────────────
  const dadAfterRevoke = await call(f, 'dad', 'session-read',
    { certificate: dadToken.certificate, scope: 'registration', request: 'dad-after-mom-revoked' });
  assert.equal(dadAfterRevoke.data.serial, serial);
  record('dad 凭自己仍然有效的授权继续读件，不受 mom 撤回影响',
    { request: 'dad-after-mom-revoked' });

  // ── 6. 仅收回共享：产权人既有会话继续可用，设备代数不变、无须重新设备签名 ─────
  const ownerAfterRevoke = await call(f, 'owner', 'session-read',
    { certificate: ownerToken.certificate, scope: 'registration', request: 'owner-after-share-revoke' });
  assert.equal(ownerAfterRevoke.data.serial, serial);
  const deviceNow = await call(f, 'owner', 'device-get', { serial });
  assert.equal(deviceNow.owner, 'owner');
  assert.equal(deviceNow.state, 'active');
  assert.equal(deviceNow.generation, 1);
  assert.equal(deviceNow.activation, activationId);
  const ownerSessionStatus = await call(f, 'owner', 'session-get',
    { id: ownerToken.certificate.body.id });
  assert.equal(ownerSessionStatus.state, 'current');
  record('产权人原会话在撤回共享后仍 current，设备 generation 仍为 1，未重新取得设备签名', {});

  // ── 7. 购买者核对成员实际办过的获准操作，并独立核验自己仍是原产权人 ───────────
  const activity = await call(f, 'owner', 'share-activity', { serial });
  const momActivity = activity.reads.filter(r => r.member === 'mom')
    .map(r => ({ request: r.request, at: r.requestedAt, scope: r.scope }));
  const dadActivity = activity.reads.filter(r => r.member === 'dad')
    .map(r => r.request);
  assert.deepEqual(momActivity.map(r => r.request).sort(),
    ['mom-registration-1', 'mom-registration-2']);
  assert.ok(dadActivity.includes('dad-registration-1'));
  assert.ok(dadActivity.includes('dad-after-mom-revoked'));
  const roster = Object.fromEntries(activity.grants.map(g => [g.member, g.status]));
  assert.deepEqual(roster, { mom: 'revoked', dad: 'active' });
  const archive = await call(f, 'auditor', 'audit-activation', { serial });
  const verified = verifyActivation(archive, f.authority.publicKey, {
    factoryKey: f.keys.factory.publicKey,
    channelKey: f.keys.channel.publicKey,
    ownerKey: f.keys.owner.publicKey
  });
  assert.equal(verified.owner, 'owner');
  assert.equal(verified.activation, activationId);
  assert.equal(verified.status, 'historically_verified');
  const subjectHistory = await call(f, 'auditor', 'audit-subject', { serial });
  const memberReadEvents = subjectHistory.events.filter(e => e.kind === 'session.read' &&
    ['mom', 'dad'].includes(e.actor));
  record('购买者通过 share-activity 核对到 mom/dad 的全部获准读件；独立核验购买者仍为原产权人',
    { momOperations: momActivity, dadRequests: dadActivity, ownership: verified });
  report.buyerCheck = {
    roster,
    memberReadEvents: memberReadEvents.map(e => ({ actor: e.actor, request: e.data.request, at: e.at })),
    originalOwnerVerification: verified
  };

  // ── 8. 设备因售后冻结：产权人与成员的当前会话同时失效 ───────────────────────
  const freeze = await call(f, 'owner', 'service-open', { serial, reason: '家用储能售后检修' });
  assert.equal(freeze.device.state, 'frozen');
  assert.equal(freeze.device.generation, 2);
  const ownerFrozenCode = await expectCode(() => call(f, 'owner', 'session-read',
    { certificate: ownerToken.certificate, scope: 'registration', request: 'owner-during-freeze' }),
    'DEVICE_NOT_ACTIVE');
  const dadFrozenCode = await expectCode(() => call(f, 'dad', 'session-read',
    { certificate: dadToken.certificate, scope: 'registration', request: 'dad-during-freeze' }),
    'DEVICE_NOT_ACTIVE');
  const momFrozenCode = await expectCode(() => call(f, 'mom', 'session-read',
    { certificate: momToken.certificate, scope: 'registration', request: 'mom-during-freeze' }),
    'SHARE_REVOKED');
  record('售后冻结推进 generation=2，产权人与 dad 的当前会话均被 DEVICE_NOT_ACTIVE 切断',
    { ownerCode: ownerFrozenCode, dadCode: dadFrozenCode, momCode: momFrozenCode });

  // 售后解除（clear）再次推进代数；旧会话不可恢复，两类人员都需重新联合认证。
  const resolved = await call(f, 'support', 'service-resolve',
    { id: freeze.case.id, disposition: 'clear', note: '检修完成，恢复使用' });
  assert.equal(resolved.device.state, 'active');
  assert.equal(resolved.device.generation, 3);
  assert.equal(await expectCode(() => call(f, 'owner', 'session-read',
    { certificate: ownerToken.certificate, scope: 'registration', request: 'owner-after-clear' }),
    'SESSION_SUPERSEDED'), 'SESSION_SUPERSEDED');
  assert.equal(await expectCode(() => call(f, 'dad', 'session-read',
    { certificate: dadToken.certificate, scope: 'registration', request: 'dad-after-clear' }),
    'SESSION_SUPERSEDED'), 'SESSION_SUPERSEDED');

  const dadNewToken = await memberLogin(f, active, dadShare, 'dad');
  const dadRecovered = await call(f, 'dad', 'session-read',
    { certificate: dadNewToken.certificate, scope: 'registration', request: 'dad-recovered' });
  assert.equal(dadRecovered.data.serial, serial);
  const ownerNewToken = await login(f, active, 'registration');
  const ownerRecovered = await call(f, 'owner', 'session-read',
    { certificate: ownerNewToken.certificate, scope: 'registration', request: 'owner-recovered' });
  assert.equal(ownerRecovered.data.serial, serial);
  record('冻结解除后旧会话均 SESSION_SUPERSEDED；dad 凭有效授权、购买者凭产权重新联合认证并读件', {});
  report.freeze = {
    caseId: freeze.case.id, frozenGeneration: 2, resolvedGeneration: 3,
    ownerBlockedDuringFreeze: ownerFrozenCode, dadBlockedDuringFreeze: dadFrozenCode,
    oldOwnerSession: 'SESSION_SUPERSEDED', oldDadSession: 'SESSION_SUPERSEDED',
    dadReauthRequest: 'dad-recovered', ownerReauthRequest: 'owner-recovered'
  };

  // ── 9. 审计完整性：外键、MAC 链、共享与全部会话证明复核通过 ──────────────────
  const integrity = await call(f, 'auditor', 'audit-integrity');
  assert.equal(integrity.status, 'verified');
  assert.equal(integrity.shares, 2);
  // owner baseline, mom, dad, dad-recovered, owner-recovered = 5 sessions.
  assert.equal(integrity.sessions, 5);
  assert.ok(integrity.audit.length >= 10);
  report.integrity = integrity;
  record('audit-integrity 复核通过（shares=2, sessions=5, 审计链长度 ' + integrity.audit.length + '）', {});

  console.log('\n================ 共享办理报告 ================');
  console.log(JSON.stringify(report, null, 2));
  console.log('\n验收清单：');
  console.log('  [x] 购买者仍是设备原产权人（独立核验 historically_verified, owner=owner）');
  console.log('  [x] 两条具名共享精确绑定 设备 home-share-01 / 成员 mom,dad / 用途 registration');
  console.log('  [x] 成员首次认证完成本人密钥+设备证明联合签名，证书绑定 grant 三元组');
  console.log('  [x] 成员仅读到登记摘要与获准详细注册资料；售后/处置/其他设备全部拒绝');
  console.log('  [x] 撤回 mom：已取 2 条结果交还核对，1 个待用挑战与现行会话被注销');
  console.log('  [x] dad 凭自己的有效授权在撤回后与冻结恢复后均能继续办理');
  console.log('  [x] 仅撤回共享时产权人原会话继续可用，generation 不变，无需重新设备签名');
  console.log('  [x] 售后冻结时产权人与成员同时失去当前会话；解除后须重新联合认证');
  console.log('  [x] 购买者可经 share-activity 核对成员实际获准操作，审计完整性通过');
  console.log('SHARING ACCEPTANCE OK');
} finally {
  await f.cleanup();
}
