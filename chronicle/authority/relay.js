import { authenticate, canonical, commitment } from '../crypto.js';
import { existing, hex, must, numeric, shape, word } from '../input.js';
import { elapsed, evidenceInterval } from './intervals.js';
import { roundRow } from './rounds.js';
import { endpoint } from './registry.js';
import { log } from './audit.js';

// A handoff only attests facts the relay itself can constrain: that it held the
// exact station parcel for this challenge, and how long that custody lasted.
// Approved link bounds come from the administrator-pinned relay path, never
// from the relay's own message.
function parseSubmission(input) {
  shape(input,['handoff','parcel']);
  shape(input.handoff,['body','signature']);
  const body=shape(input.handoff.body,
    ['round','station','relay','challenge','parcel','heldMs','epoch']);
  hex(body.round,'round');
  hex(body.challenge,'challenge');
  word(body.station,'station');
  word(body.relay,'relay');
  hex(body.parcel,'parcel');
  numeric(body.heldMs,'heldMs',0,5000);
  numeric(body.epoch,'epoch',1);
  shape(input.parcel,['body','signature']);
  const reading=shape(input.parcel.body,
    ['round','station','challenge','utc','error','epoch']);
  hex(reading.round,'round');
  hex(reading.challenge,'challenge');
  word(reading.station,'station');
  return {handoff:input.handoff,body,parcel:input.parcel,reading};
}

export function relayChallenges(ctx,actor,at) {
  const {db}=ctx;
  return db.rows(`SELECT c.*,r.epoch,r.max_rtt FROM challenges c JOIN rounds r ON r.id=c.round
    JOIN relay_paths p ON p.station=c.station
    LEFT JOIN readings x ON x.challenge=c.challenge
    WHERE p.relay=? AND p.disabled IS NULL AND r.epoch=? AND r.state='collecting'
    AND r.expires>? AND c.sent+r.max_rtt>=? AND x.challenge IS NULL
    GROUP BY c.challenge ORDER BY c.sent,c.challenge LIMIT 20`,actor.id,db.epoch,at,at)
    .map(row=>({
      round:row.round,station:row.station,challenge:row.challenge,
      epoch:row.epoch,maxRtt:row.max_rtt
    }));
}

export function acceptHandoff(ctx,actor,input,at) {
  const {db,auditKey}=ctx;
  const {handoff,body,parcel,reading}=parseSubmission(input);
  must(body.relay===actor.id,403,'RELAY_BINDING');
  const round=roundRow(db,body.round);
  must(round.epoch===db.epoch && round.expires>at,410,'ROUND_EXPIRED');
  must(round.state==='collecting',409,'ROUND_FINAL');
  const challengeRow=existing(
    db.one('SELECT * FROM challenges WHERE challenge=? AND round=? AND station=?',
      body.challenge,body.round,body.station),
    404,'CHALLENGE_UNKNOWN');
  const station=endpoint(db,body.station,'station');
  must(station.disabled===null,409,'STATION_DISABLED');
  // Deterministic path choice: when several approved qualifications for the
  // same relay/station pair are active, the lexicographically smallest id is
  // used. Bounds are frozen into the handoff row at acceptance time.
  const path=db.one(`SELECT * FROM relay_paths WHERE id=(SELECT min(p.id) FROM relay_paths p
    WHERE p.relay=? AND p.station=? AND p.disabled IS NULL) LIMIT 1`,actor.id,body.station);
  must(path,409,'RELAY_PATH_NOT_APPROVED');
  // The relay and the station parcel must describe one and the same challenge
  // and reply; the relay cannot speak for a different reading.
  must(reading.round===body.round && reading.station===body.station &&
    reading.challenge===body.challenge && reading.epoch===round.epoch,
  403,'HANDOFF_PARCEL_BINDING');
  must(commitment(parcel)===body.parcel,403,'HANDOFF_PARCEL_DIGEST');
  authenticate(actor.public_key,'handoff',handoff);
  authenticate(station.public_key,'sample',parcel);
  must(reading.error>=station.max_error,422,'ERROR_BOUND_TOO_SMALL');
  const duration=elapsed(challengeRow.sent,at);
  must(duration<=round.max_rtt,410,'ROUND_TRIP_TOO_LONG');
  // One custody chain only: the relay may bound this single parcel by its own
  // observed hold plus the two approved adjacent links. Bounds from another
  // path or another handoff can never be combined into a smaller interval.
  const transit=path.inbound_ms+body.heldMs+path.outbound_ms;
  must(transit<=duration,409,'RELAY_BOUND_INCONSISTENT');
  const handoffDigest=commitment(handoff);
  const previousHandoff=db.one('SELECT * FROM handoffs WHERE challenge=?',body.challenge);
  const previous=db.one('SELECT digest FROM readings WHERE challenge=?',body.challenge);
  if (previous) {
    // Repeated delivery of the same parcel only acknowledges the one existing
    // clock source; it can never replace the evidence or add a second vote.
    // The original custody chain stays authoritative even if another approved
    // relay later signs the same parcel — unrelated chains are never stitched.
    must(previous.digest===body.parcel,409,'READING_CONFLICT');
    if (previousHandoff) return {round:round.id,digest:body.parcel,repeated:true};
    // The reading already arrived over the direct station channel; a relay
    // handoff for it cannot attach a second, narrower custody chain.
    must(false,409,'READING_DIRECT_DELIVERED');
  }
  must(!previousHandoff,409,'HANDOFF_CONFLICT');
  const interval=evidenceInterval(reading.utc,reading.error,transit);
  db.write('INSERT INTO readings VALUES (?,?,?,?,?,?,?)',
    body.challenge,canonical(reading),parcel.signature,body.parcel,at,interval.lower,interval.upper);
  db.write('INSERT INTO handoffs VALUES (?,?,?,?,?,?,?,?,?)',
    body.challenge,actor.id,path.id,body.heldMs,path.inbound_ms,path.outbound_ms,
    canonical(body),handoff.signature,handoffDigest);
  log(db,auditKey,at,actor.id,'reading.relayed',round.id,
    {digest:body.parcel,station:body.station,relay:actor.id,path:path.id,
      roundTrip:duration,transit});
  return {round:round.id,digest:body.parcel,repeated:false};
}
