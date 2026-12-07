import assert from 'node:assert/strict';
import { mkdtemp,readFile,rm,writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fixture,fails } from './fixture.js';
import { verifyArchive } from '../chronicle/authority/bundle.js';
import { connect } from '../chronicle/transport/client.js';
import { sample } from '../chronicle/edge/station.js';
import { relay as relayEdge } from '../chronicle/edge/relay.js';
import { spawnSync } from 'node:child_process';

let cleanup;
const f=await fixture({after(fn){cleanup=fn;}});
try{
  const first=await f.operator().open({quorum:2,windowMs:2000,maxWidth:90,maxRtt:100},['north','south']);
  assert.equal(first.errors.length,0);
  assert.equal(first.challenged.length,2);
  f.advance(4);
  await f.stationClient('north').drain();
  f.advance(4);
  await f.stationClient('south').drain();
  const {estimate}=await f.operator().seal(first.round.id);
  const now=f.base+f.tick();
  await f.propose('open',{starts:now-100,ends:now+120});
  await f.propose('border',{starts:now-120,ends:now});
  await f.approve('open');
  await f.approve('border');
  const device=f.edge();
  const p=await device.time(first.round.id,100);
  const ok=await device.use('open','log-view','entry',p.id);
  assert.equal(ok.outcome,'admitted');
  const p2=await device.time(first.round.id,100);
  assert.equal((await device.use('border','log-view','other',p2.id)).outcome,'uncertain_overlap');
  const historical=(await f.proof(first.round)).proof;
  await f.disabled('north');
  await fails(f.access(historical,'open','blocked'),410,'ESTIMATE_SOURCE_RETIRED');
  await f.reopen();
  await fails(f.proof(first.round),410,'ESTIMATE_EXPIRED');
  const archive=await f.req('audit','proofs/'+p.id+'/archive');
  const evidence=await f.req('audit','rounds/'+first.round.id+'/evidence');
  const checked=verifyArchive(archive,evidence,f.authorityPublic,f.roster);
  assert.equal(checked.decision.outcome,'admitted');
  const current=await f.setClock({},['south','east']);
  const next=(await f.proof(current.round)).proof;
  assert.equal((await f.access(next,'open','after-restart')).outcome,'admitted');

  // --- Remote cabinet with no end-to-end direct channel --------------------
  // A new independent clock domain 'far-rack' can only reach the center via
  // an approved relay path. The station keeps its key and signs its own
  // reading; the relay only attests custody of that parcel and its hold.
  await f.enroll('far','station','rack-remote');
  await f.enrollRelay('hub');
  await f.approvePath('cabinet-v1','hub','far',{inbound:18,outbound:22});
  const remoteRound=await f.create({quorum:2,windowMs:3000,maxWidth:260,maxRtt:400});
  const remoteChallenge=await f.challenge(remoteRound,'far');
  const directChallenge=await f.challenge(remoteRound,'east');
  // The relay learns exactly the challenges its approved paths may carry.
  const work=await f.req('hub','relay/challenges');
  assert.deepEqual(work.map(item=>item.challenge),[remoteChallenge.challenge]);
  assert.equal(work[0].station,'far');
  // Station-side signing happens offline. Exercise the CLI parcel action via
  // a challenge file, proving no direct center channel is needed there.
  const scratch=await mkdtemp(join(tmpdir(),'chronicle-accept-'));
  const keyPath=join(scratch,'station.pem');
  // Write the enrolled station key so the offline CLI can sign the parcel.
  await writeFile(keyPath,f.endpoints.far.key.export({type:'pkcs8',format:'pem'}));
  const challengePath=join(scratch,'challenge.json');
  await writeFile(challengePath,JSON.stringify(remoteChallenge));
  const parcelPath=join(scratch,'parcel.json');
  const cli=spawnSync(process.execPath,['chronicle/cli.js','parcel',challengePath,parcelPath,'2'],{
    env:{...process.env,CHRONICLE_CLIENT_KEY:keyPath},encoding:'utf8'
  });
  assert.equal(cli.status,0,cli.stderr);
  const parcel=JSON.parse(await readFile(parcelPath,'utf8'));
  assert.equal(parcel.body.station,'far');
  assert.equal(parcel.body.challenge,remoteChallenge.challenge);
  // Physical transit passes: inbound link, relay custody, then center arrival.
  f.advance(70);
  const relayClient=relayEdge({client:connect(f.address(),f.tokens.hub),key:f.endpoints.hub.key,id:'hub'});
  const relayed=await relayClient.deliver({parcel,heldMs:5});
  assert.equal(relayed.repeated,false);
  // A second approved path delivering the same parcel later must not create a
  // second clock source or a smaller stitched interval.
  await f.enrollRelay('backup-hub');
  await f.approvePath('cabinet-v2','backup-hub','far',{inbound:5,outbound:5});
  f.advance(40);
  const duplicate=await relayEdge({
    client:connect(f.address(),f.tokens['backup-hub']),key:f.endpoints['backup-hub'].key,id:'backup-hub'
  }).deliver({parcel,heldMs:1});
  assert.equal(duplicate.repeated,true);
  assert.equal(duplicate.digest,relayed.digest);
  // Independent direct-connected station still contributes its own evidence.
  f.advance(4);
  await f.submit(directChallenge,parcel.body.utc);
  const remoteStatus=await f.req('watch','rounds/'+remoteRound.id);
  assert.equal(remoteStatus.inputs.length,2);
  assert.equal(remoteStatus.inputs.filter(item=>item.answered).length,2);
  const remoteSealed=await f.seal(remoteRound);
  assert.equal(remoteSealed.estimate.body.evidence.length,2);
  const farEvidence=remoteSealed.estimate.body.evidence.find(item=>item.station==='far');
  assert.deepEqual([farEvidence.relay,farEvidence.path],['hub','cabinet-v1']);
  // Workstation admission in-round from the relay-only evidence. The terminal
  // edge is rebuilt against the restarted service URL.
  const reopenedDevice=f.edge();
  await f.propose('cabinet',{starts:parcel.body.utc-120,ends:parcel.body.utc+120});
  await f.approve('cabinet');
  const remoteProof=await reopenedDevice.time(remoteRound.id,300);
  const admitted=await reopenedDevice.use('cabinet','log-view','remote-entry',remoteProof.id);
  assert.equal(admitted.outcome,'admitted');
  // Offline recompute from sealed materials, including the frozen relay
  // qualification. Withdrawing the path afterwards must not change history.
  const remoteBundle=await f.req('audit','rounds/'+remoteRound.id+'/evidence');
  const remoteArchive=await f.req('audit','proofs/'+remoteProof.id+'/archive');
  const offline=verifyArchive(remoteArchive,remoteBundle,f.authorityPublic,f.roster);
  assert.equal(offline.status,'historically_verified');
  assert.equal(offline.decision.outcome,'admitted');
  await f.disablePath('cabinet-v1');
  const stillOffline=verifyArchive(remoteArchive,remoteBundle,f.authorityPublic,f.roster);
  assert.equal(stillOffline.decision.interval.lower,offline.decision.interval.lower);
  // But the withdrawn path can no longer serve a new decision.
  await fails(f.proof(remoteRound),410,'RELAY_PATH_RETIRED');

  const report=await f.req('audit','integrity');
  assert.equal(report.state.decisions,4);
  assert.equal(report.state.handoffs,1);
  await rm(scratch,{recursive:true,force:true});
  console.log(JSON.stringify({previousEpoch:estimate.body.epoch,currentEpoch:f.epoch(),
    original:checked.decision.outcome,boundary:'uncertain_overlap',historical:checked.status,
    relayRound:remoteSealed.estimate.body.evidence.map(item=>({
      station:item.station,relay:item.relay??null,path:item.path??null
    })),
    remoteAdmission:admitted.outcome,offline:offline.status,
    ledger:report},null,2));
}finally{
  await cleanup();
}
