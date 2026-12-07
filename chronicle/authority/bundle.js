import { authenticate, canonical, commitment } from '../crypto.js';
import { existing, hex, must, numeric, shape, word } from '../input.js';
import { elapsed, evidenceInterval, forward, quorumEnvelope, validateInterval } from './intervals.js';
import { verdict } from './exercises.js';
import { proofBody } from './proofs.js';

export function exportBundle(db,id) {
  const e=existing(db.one(`SELECT est.*,r.epoch,r.quorum,r.max_width,r.max_rtt,r.expires AS round_end
    FROM estimates est JOIN rounds r ON r.id=est.round WHERE round=?`,hex(id,'round')),404,'ESTIMATE_UNKNOWN');
  const estimate=JSON.parse(e.envelope);
  const samples=estimate.body.evidence.map(source=>{
    const row=db.one(`SELECT c.station,c.domain,c.sent,e.public_key,e.max_error,r.received,r.signed_body,r.signature
      FROM readings r JOIN challenges c ON c.challenge=r.challenge JOIN endpoints e ON e.id=c.station
      WHERE c.round=? AND r.digest=?`,id,source.digest);
    must(row,500,'EVIDENCE_MISSING');
    const sample={
      station:row.station,domain:row.domain,publicKey:row.public_key,maxError:row.max_error,
      sent:row.sent,received:row.received,reading:{body:JSON.parse(row.signed_body),signature:row.signature}
    };
    const relayed=db.one(`SELECT h.*,re.public_key AS relay_key FROM handoffs h
      JOIN endpoints re ON re.id=h.relay
      JOIN readings r ON r.challenge=h.challenge
      WHERE r.digest=?`,source.digest);
    if (relayed) {
      sample.relay=relayed.relay;
      sample.path={id:relayed.path,inboundBoundMs:relayed.inbound_bound,outboundBoundMs:relayed.outbound_bound};
      sample.relayPublicKey=relayed.relay_key;
      sample.handoff={body:JSON.parse(relayed.signed_body),signature:relayed.signature};
      sample.heldMs=relayed.held_ms;
    }
    return sample;
  });
  return {estimate,limits:{maxRtt:e.max_rtt,maxWidth:e.max_width},sealedAt:e.sealed,
    roundEndsAt:e.round_end,samples};
}

function verifySample(source,ref,estimate,limits,sealedAt,roster) {
  shape(source,['station','domain','publicKey','maxError','sent','received','reading'],
    ['relay','path','relayPublicKey','handoff','heldMs']);
  word(source.station,'station');
  word(source.domain,'domain');
  const pin=existing(roster.get(source.station),403,'EVIDENCE_UNPINNED');
  must((pin.kind??'station')==='station' && pin.publicKey===source.publicKey &&
    pin.domain===source.domain && pin.maxError===source.maxError,
    403,'EVIDENCE_ROSTER_MISMATCH');
  shape(source.reading,['body','signature']);
  const body=shape(source.reading.body,['round','station','challenge','utc','error','epoch']);
  hex(body.challenge,'challenge');
  numeric(body.utc,'utc');
  numeric(body.error,'error',pin.maxError,2000);
  authenticate(pin.publicKey,'sample',source.reading);
  must(body.round===estimate.round && body.epoch===estimate.epoch && body.station===source.station &&
    ref.station===source.station && ref.domain===source.domain && ref.digest===commitment(source.reading) &&
    ref.sent===source.sent && ref.received===source.received,
  403,'EVIDENCE_MISMATCH');
  numeric(source.sent,'sent');
  numeric(source.received,'received',source.sent,sealedAt);
  const duration=elapsed(source.sent,source.received);
  must(duration<=limits.maxRtt,409,'EVIDENCE_ROUND_TRIP');
  let transit=duration;
  if (source.relay!==undefined) {
    // The relay only proves custody of the same parcel and the hold it
    // observed. The two link bounds are the administrator-approved path
    // snapshot carried inside the sealed evidence, and re-checked against the
    // historical relay pin so an offlined path still verifies exactly as it
    // was qualified at the time.
    word(source.relay,'relay');
    shape(source.path,['id','inboundBoundMs','outboundBoundMs']);
    word(source.path.id,'path');
    numeric(source.path.inboundBoundMs,'inboundBoundMs',1,5000);
    numeric(source.path.outboundBoundMs,'outboundBoundMs',1,5000);
    numeric(source.heldMs,'heldMs',0,5000);
    shape(source.handoff,['body','signature']);
    const relayPin=existing(roster.get(source.relay),403,'EVIDENCE_RELAY_UNPINNED');
    must(relayPin.kind==='relay',403,'EVIDENCE_RELAY_ROSTER_MISMATCH');
    authenticate(relayPin.publicKey,'handoff',source.handoff);
    must(relayPin.publicKey===source.relayPublicKey,403,'EVIDENCE_RELAY_ROSTER_MISMATCH');
    const hb=shape(source.handoff.body,['round','station','relay','challenge','parcel','heldMs','epoch']);
    hex(hb.parcel,'parcel');
    must(hb.round===body.round && hb.challenge===body.challenge && hb.station===source.station &&
      hb.relay===source.relay && hb.epoch===body.epoch && hb.heldMs===source.heldMs &&
      hb.parcel===ref.digest &&
      (ref.relay??null)===source.relay && (ref.path??null)===source.path.id,
    403,'HANDOFF_MISMATCH');
    transit=source.path.inboundBoundMs+source.heldMs+source.path.outboundBoundMs;
    must(transit<=duration,409,'HANDOFF_TRANSIT_INCONSISTENT');
  } else {
    must(ref.relay===undefined && ref.path===undefined,403,'HANDOFF_MISMATCH');
  }
  return forward(evidenceInterval(body.utc,body.error,transit),elapsed(source.received,sealedAt));
}

export function verifyBundle(bundle,authority,roster) {
  shape(bundle,['estimate','limits','sealedAt','roundEndsAt','samples']);
  shape(bundle.estimate,['body','signature']);
  const body=shape(bundle.estimate.body,['round','epoch','lower','upper','quorum','maxRtt','maxWidth','sealedAt','roundEndsAt','evidence']);
  shape(bundle.limits,['maxRtt','maxWidth']);
  hex(body.round,'round');
  numeric(body.epoch,'epoch',1);
  validateInterval(body);
  numeric(body.quorum,'quorum',2,9);
  numeric(bundle.limits.maxRtt,'maxRtt',10,5000);
  numeric(bundle.limits.maxWidth,'maxWidth',10,20000);
  numeric(bundle.sealedAt,'sealedAt');
  numeric(bundle.roundEndsAt,'roundEndsAt',bundle.sealedAt+1);
  must(body.maxRtt===bundle.limits.maxRtt && body.maxWidth===bundle.limits.maxWidth &&
    body.sealedAt===bundle.sealedAt && body.roundEndsAt===bundle.roundEndsAt,403,'BUNDLE_LIMIT_BINDING');
  must(roster instanceof Map,422,'ROSTER_REQUIRED');
  authenticate(authority,'estimate',bundle.estimate);
  must(Array.isArray(bundle.samples) && Array.isArray(body.evidence) &&
    bundle.samples.length===body.evidence.length && bundle.samples.length<=15,409,'EVIDENCE_COUNT');
  const intervals=bundle.samples.map((sample,index)=>{
    const reference=shape(body.evidence[index],['station','domain','digest','sent','received'],['relay','path']);
    return verifySample(sample,reference,body,bundle.limits,bundle.sealedAt,roster);
  });
  must(new Set(bundle.samples.map(item=>item.domain)).size===bundle.samples.length,
    409,'EVIDENCE_DOMAIN_DUPLICATE');
  const result=quorumEnvelope(intervals,body.quorum,bundle.limits.maxWidth);
  must(result.ok && result.lower===body.lower && result.upper===body.upper,409,'ESTIMATE_RECONSTRUCTION');
  return {round:body.round,epoch:body.epoch,lower:body.lower,upper:body.upper,status:'historically_verified'};
}

export function proofArchive(db,id) {
  const row=existing(db.one('SELECT * FROM time_proofs WHERE id=?',hex(id,'proof')),404,'PROOF_UNKNOWN');
  const verification=db.one('SELECT certificate FROM accesses WHERE proof=?',id);
  return {
    proof:JSON.parse(row.envelope),issuedAt:row.issued,expiresAt:row.expires,
    decision:verification?JSON.parse(verification.certificate):null
  };
}

export function verifyArchive(archive,bundle,authority,roster) {
  shape(archive,['proof','issuedAt','expiresAt','decision']);
  const estimate=verifyBundle(bundle,authority,roster);
  const proof=proofBody(archive.proof);
  authenticate(authority,'time-proof',archive.proof);
  must(proof.estimate===commitment(bundle.estimate) && proof.round===estimate.round && proof.epoch===estimate.epoch,
    403,'ARCHIVE_ANCESTOR_MISMATCH');
  numeric(archive.issuedAt,'issuedAt',bundle.sealedAt);
  numeric(archive.expiresAt,'expiresAt',archive.issuedAt+1);
  const bounds=forward(estimate,elapsed(bundle.sealedAt,archive.issuedAt));
  must(bounds.lower===proof.lower && bounds.upper===proof.upper &&
    archive.expiresAt-archive.issuedAt===proof.lifetime,409,'ARCHIVE_TIME_MISMATCH');
  const decision=archive.decision===null?null:verifyDecision(archive.decision,proof,archive,authority);
  return {proof:proof.id,round:proof.round,epoch:proof.epoch,terminal:proof.terminal,
    status:'historically_verified',interval:bounds,decision};
}

function verifyDecision(envelope,proof,archive,authority) {
  shape(envelope,['body','signature']);
  const body=shape(envelope.body,['exercise','terminal','service','request','digest','proof',
    'interval','outcome','epoch','observedAt','window','approvedBy']);
  authenticate(authority,'decision',envelope);
  for (const key of ['exercise','terminal','service','request','approvedBy']) word(body[key],key);
  hex(body.digest,'digest');
  must(body.proof===proof.id && body.terminal===proof.terminal && body.epoch===proof.epoch,
    403,'ARCHIVE_DECISION_BINDING');
  numeric(body.observedAt,'observedAt',archive.issuedAt,archive.expiresAt-1);
  shape(body.window,['starts','ends']);
  numeric(body.window.starts,'starts');
  numeric(body.window.ends,'ends',body.window.starts+1);
  shape(body.interval,['lower','upper']);
  validateInterval(body.interval);
  const interval=forward(proof,elapsed(archive.issuedAt,body.observedAt));
  must(canonical(body.interval)===canonical(interval) && body.outcome===verdict(interval,body.window),
    409,'ARCHIVE_DECISION_INTERVAL');
  return {exercise:body.exercise,service:body.service,request:body.request,outcome:body.outcome,interval};
}
