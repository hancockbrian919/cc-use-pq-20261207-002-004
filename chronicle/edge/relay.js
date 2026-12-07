import { commitment, signed } from '../crypto.js';
import { hex, must, numeric, word } from '../input.js';

// The relay never sees the station's private key: the station hands over its
// signed reading parcel out-of-band. The relay attests only the custody fact
// for the same challenge/reply and the hold duration it actually observed.
// The handoff has no self-generated timestamp, and a retransmit within one
// relay process reuses the exact signed envelope; another relay delivering the
// same parcel may issue its own attestation, but the center keeps the original
// custody chain and treats any repeat as one clock source.
export function handoffEnvelope({key,relay,station,round,challenge,parcelDigest,heldMs,epoch}) {
  word(relay,'relay');
  word(station,'station');
  hex(round,'round');
  hex(challenge,'challenge');
  hex(parcelDigest,'parcelDigest');
  numeric(heldMs,'heldMs',0,5000);
  numeric(epoch,'epoch',1);
  return signed(key,'handoff',{
    round,station,relay,challenge,parcel:parcelDigest,heldMs,epoch
  });
}

export function relay({client,key,id}) {
  word(id,'relay');
  const attested=new Map();
  return {
    async challenges() {
      return client.request('/v1/relay/challenges');
    },
    async deliver({parcel,heldMs}) {
      must(parcel && typeof parcel==='object' && parcel.body && typeof parcel.signature==='string',
        422,'INVALID_PARCEL');
      const body=parcel.body;
      // Retransmission reuses the exact signed handoff so a lost confirmation
      // never produces two different attestations for one custody event.
      let envelope=attested.get(body.challenge);
      if (envelope) {
        must(envelope.body.heldMs===heldMs,409,'HANDOFF_RETRY_MISMATCH');
      } else {
        envelope=handoffEnvelope({
          key,relay:id,station:word(body.station,'station'),round:hex(body.round,'round'),
          challenge:hex(body.challenge,'challenge'),parcelDigest:commitment(parcel),
          heldMs,epoch:numeric(body.epoch,'epoch',1)
        });
        attested.set(body.challenge,envelope);
      }
      return client.request('/v1/relay/handoffs','POST',{
        handoff:envelope,parcel
      });
    }
  };
}
