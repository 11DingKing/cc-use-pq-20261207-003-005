import { canonical, requireThat, sha } from '../identity/format.js';
import { verify } from '../identity/keys.js';
import { chain } from './ledger.js';
import { activationArchive, verifyActivation } from './archive.js';
import { SHARE_SCOPES } from '../access/sharing.js';

function check(value,description) {
  requireThat(value,500,'INTEGRITY_'+description);
}

export function integrity(ctx,actor) {
  requireThat(['admin','auditor'].includes(actor.role),403,'ROLE_MISMATCH');
  check(!ctx.db.all('PRAGMA foreign_key_check').length,'FOREIGN_KEYS');
  const audit=chain(ctx);
  let devices=0;
  let activations=0;
  let sessions=0;
  let shares=0;
  for(const row of ctx.db.all('SELECT * FROM devices ORDER BY serial')){
    devices++;
    check((row.state==='pending')===(row.qualified_at===null),'QUALIFICATION');
    if(row.batch){
      const membership=ctx.db.get('SELECT * FROM batch_devices WHERE serial=?',row.serial);
      check(membership?.batch===row.batch,'BATCH_MEMBERSHIP');
      const shipment=ctx.db.get('SELECT * FROM batches WHERE id=?',row.batch);
      check(sha(JSON.parse(shipment.manifest))===shipment.manifest_digest,'MANIFEST');
      if(row.state==='qualified') check(shipment.dispatched_at===null,'DISPATCH_STATE');
      else if(row.state==='in_transit') check(shipment.dispatched_at!==null&&shipment.received_at===null,'TRANSIT_STATE');
      else check(shipment.received_at!==null&&row.custodian===shipment.channel,'CUSTODY_STATE');
    }else check(['pending','qualified'].includes(row.state),'MISSING_BATCH');
    if(row.activation){
      const packageRecord=activationArchive(ctx,actor,{serial:row.serial});
      const result=verifyActivation(packageRecord,ctx.authorityPublic,{
        factoryKey:packageRecord.factoryKey,channelKey:packageRecord.channelKey,ownerKey:packageRecord.ownerKey});
      check(result.owner===row.owner&&result.activation===row.activation,'ACTIVATION');
      const invitation=ctx.db.get('SELECT * FROM invitations WHERE activation=?',row.activation);
      check(invitation?.claimed_at===result.at&&invitation.serial===row.serial&&invitation.owner===row.owner,'INVITATION');
      activations++;
    }else check(row.owner===null,'OWNER_WITHOUT_ACTIVATION');
    const open=ctx.db.get("SELECT * FROM service_cases WHERE serial=? AND state='open'",row.serial);
    check(Boolean(open)===(row.state==='frozen'),'SERVICE_STATE');
    if(open) check(open.generation===row.generation&&open.owner===row.owner,'CASE_GENERATION');
  }
  for(const row of ctx.db.all('SELECT * FROM shares ORDER BY created_at,id')){
    shares++;
    const owner=ctx.db.get('SELECT role FROM people WHERE id=?',row.owner);
    const member=ctx.db.get('SELECT role FROM people WHERE id=?',row.member);
    const dev=ctx.db.get('SELECT * FROM devices WHERE serial=?',row.serial);
    check(owner?.role==='owner'&&member?.role==='member'&&dev?.owner===row.owner,'SHARE_PARTIES');
    const scopes=JSON.parse(row.scopes);
    check(Array.isArray(scopes)&&scopes.length>0&&new Set(scopes).size===scopes.length&&
      scopes.every(scope=>SHARE_SCOPES.includes(scope)),'SHARE_SCOPES');
    if(row.revoked_at!==null){
      check(row.revoked_by!==null&&row.revoke_reason!==null,'SHARE_REVOCATION');
    }else{
      check(!ctx.db.get('SELECT 1 FROM shares WHERE serial=? AND member=? AND revoked_at IS NULL AND id<>?',
        row.serial,row.member,row.id),'SHARE_UNIQUE_ACTIVE');
    }
  }
  for(const row of ctx.db.all('SELECT * FROM sessions ORDER BY id')){
    sessions++;
    const body=verify(ctx.authorityPublic,'session-certificate',JSON.parse(row.certificate));
    const dev=ctx.db.get('SELECT * FROM devices WHERE serial=?',row.serial);
    const deviceProof=JSON.parse(row.device_proof);
    const holderProof=JSON.parse(row.owner_proof);
    if(row.kind==='member'){
      const grant=ctx.db.get('SELECT * FROM shares WHERE id=?',row.grant);
      const member=ctx.db.get('SELECT public_key,role FROM people WHERE id=?',row.grantee);
      check(body.kind==='member'&&body.id===row.id&&body.serial===row.serial&&body.owner===row.owner&&
        body.member===row.grantee&&body.grant===row.grant&&body.challenge===row.challenge&&
        body.generation===row.generation&&body.issued===row.issued&&body.expires===row.expires&&
        body.scope===row.scope,'MEMBER_SESSION_CERTIFICATE');
      check(member?.role==='member'&&row.owner===dev.owner&&row.grantee===body.member&&
        grant&&grant.serial===row.serial&&grant.member===row.grantee&&grant.owner===dev.owner&&
        JSON.parse(grant.scopes).includes(row.scope),'MEMBER_SESSION_GRANT');
      const challenge=verify(member.public_key,'member-session',holderProof);
      const other=verify(dev.public_key,'device-session',deviceProof);
      check(canonical(challenge)===canonical(other)&&challenge.id===body.challenge&&
        challenge.actor===row.grantee&&challenge.subject===row.serial&&challenge.purpose==='session'&&
        canonical(challenge.binding)===canonical({serial:body.serial,owner:body.owner,member:body.member,
          grant:body.grant,generation:body.generation,activation:body.activation,scope:body.scope})&&
        row.issued>=challenge.issued&&row.issued<challenge.expires&&
        sha(holderProof)===body.memberProof&&sha(deviceProof)===body.deviceProof,
        'MEMBER_SESSION_PROOF');
      check(row.generation<=dev.generation&&row.owner===dev.owner&&row.grantee!==null&&
        row.expires-row.issued===300000,'MEMBER_SESSION_RANGE');
      continue;
    }
    check(body.id===row.id&&body.serial===row.serial&&body.owner===row.owner&&body.challenge===row.challenge&&
      body.generation===row.generation&&body.issued===row.issued&&body.expires===row.expires&&
      body.scope===row.scope,'SESSION_CERTIFICATE');
    const participant=ctx.db.get('SELECT public_key FROM people WHERE id=?',row.owner);
    const ownerProof=holderProof;
    const challenge=verify(participant.public_key,'owner-session',ownerProof);
    const other=verify(dev.public_key,'device-session',deviceProof);
    check(canonical(challenge)===canonical(other)&&challenge.id===body.challenge&&
      challenge.actor===row.owner&&challenge.subject===row.serial&&challenge.purpose==='session'&&
      canonical(challenge.binding)===canonical({serial:body.serial,owner:body.owner,generation:body.generation,
        activation:body.activation,scope:body.scope})&&row.issued>=challenge.issued&&row.issued<challenge.expires&&
      body.activation===dev.activation&&sha(ownerProof)===body.ownerProof&&sha(deviceProof)===body.deviceProof,'SESSION_PROOF');
    check(row.generation<=dev.generation&&row.owner===dev.owner&&row.expires-row.issued===300000,'SESSION_RANGE');
  }
  return {audit,devices,activations,sessions,shares,status:'verified'};
}
