import assert from 'node:assert/strict';
import test from 'node:test';
import { fixture,fails,keys } from './fixture.js';
import { verifyBundle,verifyArchive } from '../chronicle/authority/bundle.js';
import { encodePublic } from '../chronicle/crypto.js';
import { evidenceInterval } from '../chronicle/authority/intervals.js';

test('relay path qualification is administrator pinned and immutable per id',async t=>{
  const f=await fixture(t);
  await f.enrollRelay('hub');
  await fails(f.req('watch','relay-paths','POST',{
    id:'p1',relay:'hub',station:'north',inboundBoundMs:20,outboundBoundMs:20
  }),403,'ROLE_DENIED');
  await fails(f.approvePath('p1','north','north'),404,'ENDPOINT_UNKNOWN');
  await fails(f.approvePath('p1','hub','bench'),404,'ENDPOINT_UNKNOWN');
  await fails(f.approvePath('p1','hub','hub'),404,'ENDPOINT_UNKNOWN');
  const path=await f.approvePath('p1','hub','north');
  assert.deepEqual(path,{id:'p1',relay:'hub',station:'north',inboundBoundMs:20,outboundBoundMs:20,
    enrolledAt:path.enrolledAt,disabledAt:null});
  await fails(f.approvePath('p1','hub','north',{inbound:30}),409,'RELAY_PATH_EXISTS');
  // Tighter or looser bounds require a new qualification; old id stays frozen.
  const p2=await f.approvePath('p2','hub','north',{inbound:10,outbound:10});
  assert.equal(p2.disabledAt,null);
  const listed=await f.req('audit','relay-paths');
  assert.equal(listed.length,2);
  const off=await f.disablePath('p1');
  assert.notEqual(off.disabledAt,null);
  assert.equal((await f.disablePath('p1')).repeated,true);
  const still=await f.req('audit','relay-paths');
  assert.equal(still.find(item=>item.id==='p1').disabledAt,off.disabledAt);
  assert.equal(still.find(item=>item.id==='p2').disabledAt,null);
});

test('remote station reading arrives through one approved relay chain with narrowed interval',async t=>{
  const f=await fixture(t);
  await f.enrollRelay('hub');
  await f.approvePath('p-north','hub','north',{inbound:15,outbound:25});
  const round=await f.create({quorum:2,maxWidth:120,maxRtt:200});
  const remote=await f.challenge(round,'north');
  const local=await f.challenge(round,'south');
  assert.deepEqual((await f.req('hub','relay/challenges')).map(item=>item.challenge),[remote.challenge]);
  const parcel=f.remoteParcel(remote);
  // A relay credential can never post station readings and vice versa.
  await fails(f.req('hub','station/readings','POST',parcel),403,'ROLE_DENIED');
  await fails(f.req('north','relay/handoffs','POST',{handoff:{},parcel}),403,'ROLE_DENIED');
  // The remote cabinet has no direct channel in deployment; its parcel only
  // moves through the relay below.
  f.advance(60);
  const delivered=await f.relayDeliver('hub',parcel,4);
  assert.equal(delivered.repeated,false);
  // Direct station answers as an independent source in the same round, using
  // the same trusted UTC reference as the remote cabinet's signed reading.
  f.advance(3);
  await f.submit(local,parcel.body.utc);
  const status=await f.req('watch','rounds/'+round.id);
  const relayed=status.inputs.find(item=>item.station==='north');
  assert.equal(relayed.relay,'hub');
  assert.equal(relayed.path,'p-north');
  assert.equal(relayed.relayFenced,false);
  const sealed=await f.seal(round);
  assert.equal(sealed.estimate.body.evidence.find(item=>item.station==='north').relay,'hub');
  // The parcel's evidence uses the approved chain (15+4+25), not the full
  // 60 ms challenge duration, so its interval is narrower.
  const expected=evidenceInterval(parcel.body.utc,parcel.body.error,15+4+25);
  const broad=evidenceInterval(parcel.body.utc,parcel.body.error,60);
  assert.equal(broad.upper-expected.upper,16);
  const evidence=await f.req('audit','rounds/'+round.id+'/evidence');
  const sample=evidence.samples.find(item=>item.station==='north');
  assert.equal(sample.relay,'hub');
  assert.deepEqual(sample.path,{id:'p-north',inboundBoundMs:15,outboundBoundMs:25});
  assert.equal(sample.heldMs,4);
  const checked=verifyBundle(evidence,f.authorityPublic,f.roster);
  assert.equal(checked.status,'historically_verified');
  assert.equal(checked.lower,sealed.estimate.body.lower);
  const integrity=await f.req('audit','integrity');
  assert.equal(integrity.state.handoffs,1);
});

test('repeated delivery over different paths is one clock source and cannot stitch bounds',async t=>{
  const f=await fixture(t);
  await f.enrollRelay('hub');
  await f.enrollRelay('backup');
  await f.approvePath('a','hub','north',{inbound:15,outbound:25});
  await f.approvePath('b','backup','north',{inbound:8,outbound:8});
  const round=await f.create({quorum:2,maxWidth:120,maxRtt:300});
  const remote=await f.challenge(round,'north');
  await f.challenge(round,'south');
  const parcel=f.remoteParcel(remote);
  f.advance(60);
  const first=await f.relayDeliver('hub',parcel,4);
  // Same parcel reaching the center again via another approved relay path:
  // acknowledged as repeated, never counted twice, never re-bounded.
  f.advance(20);
  const again=await f.relayDeliver('backup',parcel,1);
  assert.equal(again.repeated,true);
  assert.equal(again.digest,first.digest);
  const status=await f.req('watch','rounds/'+round.id);
  assert.equal(status.inputs.filter(item=>item.answered).length,1);
  const stored=await f.req('audit','rounds/'+round.id);
  assert.equal(stored.inputs.find(item=>item.station==='north').relay,'hub');
  // A different parcel for the same challenge is a conflict, not a replacement.
  const altered=f.remoteParcel(remote,f.base+f.tick()+500);
  await fails(f.relayDeliver('hub',altered,1),409,'READING_CONFLICT');
  // A relay cannot vouch for a parcel whose station signature does not cover
  // the exact reading body it presents (a re-signed body fails station auth).
  const foreignParcel={...parcel,body:{...parcel.body,utc:parcel.body.utc+1}};
  await fails(f.relayDeliver('hub',foreignParcel,1),403,'INVALID_SIGNATURE');
});

test('relay may only attest parcels for an approved enabled path and consistent bounds',async t=>{
  const f=await fixture(t);
  await f.enrollRelay('hub');
  await f.enrollRelay('stranger');
  await f.approvePath('p1','hub','north',{inbound:8,outbound:8});
  const round=await f.create({quorum:2,maxWidth:100});
  const target=await f.challenge(round,'north');
  const parcel=f.remoteParcel(target);
  await fails(f.relayDeliver('stranger',parcel,1),409,'RELAY_PATH_NOT_APPROVED');
  // Handover whose claimed chain cannot fit the actual challenge elapsed time
  // cannot be used to manufacture a narrow interval.
  f.advance(10);
  await fails(f.relayDeliver('hub',parcel,20),409,'RELAY_BOUND_INCONSISTENT');
  f.advance(30);
  const ok=await f.relayDeliver('hub',parcel,2);
  assert.equal(ok.repeated,false);
  const second=await f.create({maxRtt:100});
  const late=await f.challenge(second,'north');
  const lateParcel=f.remoteParcel(late);
  f.advance(120);
  await fails(f.relayDeliver('hub',lateParcel,1),410,'ROUND_TRIP_TOO_LONG');
});

test('a direct reading cannot later be retro-fitted with a narrower relay chain',async t=>{
  const f=await fixture(t);
  await f.enrollRelay('hub');
  await f.approvePath('p1','hub','north',{inbound:8,outbound:8});
  const round=await f.create({quorum:2,maxWidth:300,maxRtt:300});
  const target=await f.challenge(round,'north');
  const parcel=f.remoteParcel(target);
  f.advance(10);
  await f.submit(target,parcel.body.utc);
  f.advance(10);
  await fails(f.relayDeliver('hub',parcel,1),409,'READING_DIRECT_DELIVERED');
  // Retransmitting the same direct reading remains the ordinary repeated path.
  const again=await f.submit(target,parcel.body.utc);
  assert.equal(again.repeated,true);
});

test('disabling a relay or its path fences new decisions but keeps history recomputable',async t=>{
  const f=await fixture(t);
  await f.enrollRelay('hub');
  await f.approvePath('p1','hub','north',{inbound:12,outbound:12});
  const round=await f.create({quorum:2,maxWidth:200,maxRtt:300});
  const remote=await f.challenge(round,'north');
  const local=await f.challenge(round,'south');
  const parcel=f.remoteParcel(remote);
  f.advance(30);
  await f.relayDeliver('hub',parcel,3);
  f.advance(3);
  await f.submit(local,parcel.body.utc);
  const sealed=await f.seal(round);
  assert.equal(sealed.estimate.body.evidence.length,2);
  await f.propose();
  await f.approve('reading');
  const first=(await f.proof(round)).proof;
  assert.equal((await f.access(first)).outcome,'admitted');
  await f.disablePath('p1');
  await fails(f.proof(round),410,'RELAY_PATH_RETIRED');
  const preview=await f.req('watch','rounds/'+round.id+'/preview');
  assert.equal(preview.sources.find(s=>s.station==='north').status,'relay_path_disabled');
  const readiness=await f.req('watch','rounds/'+round.id+'/readiness/bench');
  assert.deepEqual(readiness.blockers,['estimate_relay_paths_disabled']);
  assert.deepEqual(readiness.retiredRelays,['hub']);
  // Sealed evidence still verifies offline against the frozen path snapshot.
  const evidence=await f.req('audit','rounds/'+round.id+'/evidence');
  const checked=verifyBundle(evidence,f.authorityPublic,f.roster);
  assert.equal(checked.status,'historically_verified');
  // Enabling a replacement path allows a fresh round using the same station.
  await f.approvePath('p2','hub','north',{inbound:18,outbound:18});
  const fresh=await f.create({quorum:2,maxWidth:300,maxRtt:300});
  const r2=await f.challenge(fresh,'north');
  const s2=await f.challenge(fresh,'south');
  const parcel2=f.remoteParcel(r2);
  f.advance(50);
  await f.relayDeliver('hub',parcel2,2);
  f.advance(3);
  await f.submit(s2,parcel2.body.utc);
  const sealed2=await f.seal(fresh);
  assert.equal(sealed2.estimate.body.evidence.find(item=>item.station==='north').path,'p2');
  // Disabling the relay itself fences every path it serves.
  await f.disabled('hub');
  await fails(f.proof(fresh),410,'RELAY_PATH_RETIRED');
});

test('offline verifier pins relay identity and rejects spliced or altered handoffs',async t=>{
  const f=await fixture(t);
  await f.enrollRelay('hub');
  await f.approvePath('p1','hub','north',{inbound:12,outbound:12});
  const round=await f.create({quorum:2,maxWidth:300,maxRtt:300});
  const remote=await f.challenge(round,'north');
  const local=await f.challenge(round,'south');
  const parcel=f.remoteParcel(remote);
  f.advance(30);
  await f.relayDeliver('hub',parcel,3);
  f.advance(3);
  await f.submit(local,parcel.body.utc);
  await f.seal(round);
  await f.propose();
  await f.approve('reading');
  const proof=(await f.proof(round)).proof;
  const decision=await f.access(proof);
  const evidence=await f.req('audit','rounds/'+round.id+'/evidence');
  const archive=await f.req('audit','proofs/'+proof.body.id+'/archive');
  const result=verifyArchive(archive,evidence,f.authorityPublic,f.roster);
  assert.equal(result.decision.outcome,decision.outcome);
  const sample=evidence.samples.find(item=>item.relay);
  // Roster without the relay cannot verify its handoff.
  const truncated=new Map([...f.roster].filter(([id])=>id!=='hub'));
  assert.throws(()=>verifyBundle(evidence,f.authorityPublic,truncated),/EVIDENCE_RELAY_UNPINNED/);
  // A relay pin with a replaced key is rejected rather than trusted.
  const rogue=keys();
  const wrongRoster=new Map(f.roster);
  wrongRoster.set('hub',{kind:'relay',publicKey:encodePublic(rogue)});
  assert.throws(()=>verifyBundle(evidence,f.authorityPublic,wrongRoster),/INVALID_SIGNATURE/);
  // Loosening the frozen link bounds changes the reconstructed chain and
  // cannot be reconciled with the sealed evidence.
  const loosened=structuredClone(evidence);
  loosened.samples.find(item=>item.relay).path.outboundBoundMs=99;
  assert.throws(()=>verifyBundle(loosened,f.authorityPublic,f.roster),/HANDOFF_(MISMATCH|TRANSIT_INCONSISTENT)/);
  // A path id rewrite breaks the binding to the signed estimate reference.
  const rerouted=structuredClone(evidence);
  rerouted.samples.find(item=>item.relay).path.id='other-path';
  assert.throws(()=>verifyBundle(rerouted,f.authorityPublic,f.roster),/HANDOFF_MISMATCH/);
  // Tampering with attested hold time fails signature verification.
  const altered=structuredClone(evidence);
  altered.samples.find(item=>item.relay).handoff.body.heldMs=99;
  assert.throws(()=>verifyBundle(altered,f.authorityPublic,f.roster),/INVALID_SIGNATURE/);
});

test('withdrawing a path removes its challenges from the relay work list and marks preview',async t=>{
  const f=await fixture(t);
  await f.enrollRelay('hub');
  await f.approvePath('p1','hub','north',{inbound:8,outbound:8});
  const round=await f.create({quorum:2,maxWidth:300,maxRtt:300});
  const target=await f.challenge(round,'north');
  assert.equal((await f.req('hub','relay/challenges')).length,1);
  await f.disablePath('p1');
  assert.deepEqual(await f.req('hub','relay/challenges'),[]);
  // No usable route remains: handoff acceptance is refused outright.
  const parcel=f.remoteParcel(target);
  f.advance(10);
  await fails(f.relayDeliver('hub',parcel,1),409,'RELAY_PATH_NOT_APPROVED');
  const preview=await f.req('watch','rounds/'+round.id+'/preview');
  assert.equal(preview.sources[0].status,'waiting');
  // Re-qualifying under a new path restores service for new rounds.
  await f.approvePath('p2','hub','north',{inbound:12,outbound:12});
  const fresh=await f.create({quorum:2,maxWidth:300,maxRtt:300});
  const again=await f.challenge(fresh,'north');
  const listed=await f.req('hub','relay/challenges');
  assert.equal(listed.find(item=>item.challenge===again.challenge).round,fresh.id);
});

test('relay-served and direct stations still provide independent domain evidence together',async t=>{
  const f=await fixture(t);
  await f.enrollRelay('hub');
  await f.approvePath('p-east','hub','east',{inbound:6,outbound:6});
  const round=await f.create({quorum:3,maxWidth:400,maxRtt:400});
  const a=await f.challenge(round,'north');
  const b=await f.challenge(round,'south');
  const c=await f.challenge(round,'east');
  const parcel=f.remoteParcel(c);
  f.advance(20);
  await f.relayDeliver('hub',parcel,2);
  f.advance(3);
  await f.submit(a,parcel.body.utc);
  f.advance(3);
  await f.submit(b,parcel.body.utc);
  const sealed=await f.seal(round);
  assert.equal(sealed.estimate.body.evidence.length,3);
  const domains=new Set(sealed.estimate.body.evidence.map(item=>item.domain));
  assert.equal(domains.size,3);
  await f.propose();
  await f.approve('reading');
  const proof=(await f.proof(round)).proof;
  assert.equal((await f.access(proof)).outcome,'admitted');
});
