import { existing, hex, must, numeric, word } from '../input.js';
import { roundRow, usableSamples, estimateSupportView } from './rounds.js';
import { elapsed, forward, quorumEnvelope } from './intervals.js';
import { classifyReading, referenceGroups, stationTimeline } from './reference.js';

function asRound(row, now, epoch) {
  let status=row.state;
  if (status==='collecting' && (row.epoch!==epoch || row.expires<=now)) status='expired';
  return {round:row.id,epoch:row.epoch,status,createdAt:row.created,roundEndsAt:row.expires,
    quorum:row.quorum,maximumWidth:row.max_width,submittedSamples:row.sample_count};
}

export function recentRounds(db,at,limit,epoch) {
  numeric(limit,'limit',1,100);
  numeric(epoch,'epoch',0);
  const rows=db.rows(`SELECT r.*, (SELECT count(*) FROM readings x JOIN challenges c ON
    c.challenge=x.challenge WHERE c.round=r.id) AS sample_count
    FROM rounds r WHERE (?=0 OR epoch=?) ORDER BY epoch DESC,created DESC,id LIMIT ?`,epoch,epoch,limit);
  return {currentEpoch:db.epoch,rounds:rows.map(row=>asRound(row,at,db.epoch))};
}

export function preview(ctx,id,at) {
  const {db}=ctx;
  const row=roundRow(db,id);
  const state=row.state!=='collecting'?row.state:row.epoch!==db.epoch || at>=row.expires?'expired':'collecting';
  const observed=db.rows(`SELECT c.station,c.domain,c.sent,e.disabled,e.reference,x.received
    FROM challenges c JOIN endpoints e ON e.id=c.station
    LEFT JOIN readings x ON x.challenge=c.challenge WHERE c.round=? ORDER BY c.sent,c.station`,id);
  const sources=observed.map(source=>{
    let status='waiting';
    if(source.disabled!==null)status='disabled';
    else if(source.received!==null)status='answered';
    else if(state!=='collecting' || at-source.sent>row.max_rtt)status='closed_without_answer';
    const phase=source.received===null?null:
      classifyReading(db,source.station,source.sent,source.received);
    return {station:source.station,domain:source.domain,status,
      phase:phase?.phase??null,reference:phase?.reference??null,
      before:phase?.ambiguous?phase.before:null,after:phase?.ambiguous?phase.after:null};
  });
  if(state!=='collecting') return {round:id,status:state,sources,fresh:false};
  const inputs=usableSamples(db,id);
  const projected=inputs.map(sample=>({
    ...sample,
    interval:forward({lower:sample.low,upper:sample.high},elapsed(sample.received,at))
  }));
  const known=projected.filter(sample=>!sample.phase.ambiguous);
  const ambiguous=projected.filter(sample=>sample.phase.ambiguous);
  const groups=referenceGroups(known.map(sample=>({
    reference:sample.phase.reference,lower:sample.interval.lower,upper:sample.interval.upper,
    station:sample.station
  })));
  const result=quorumEnvelope(groups.map(({lower,upper})=>({lower,upper})),row.quorum,row.max_width);
  return {round:id,status:state,sources,fresh:true,eligible:result.ok,reason:result.reason??null,
    mostSupport:result.highest,independentReferences:groups.length,
    references:groups.map(group=>group.reference),
    ambiguousReadings:ambiguous.map(sample=>({
      station:sample.station,sent:sample.sent,received:sample.received,
      before:sample.phase.before,after:sample.phase.after
    })),
    lower:result.lower??null,upper:result.upper??null};
}

export function stationSummary(db,station,limit) {
  const id=word(station,'station');
  const entry=existing(db.one("SELECT id,domain,reference,enrolled,disabled,max_error FROM endpoints WHERE id=? AND kind='station'",id),
    404,'ENDPOINT_UNKNOWN');
  numeric(limit,'limit',1,100);
  const samples=db.rows(`SELECT c.round,c.sent,r.epoch,r.state,x.received,x.digest,e.digest AS estimate
    FROM challenges c JOIN rounds r ON r.id=c.round LEFT JOIN readings x ON x.challenge=c.challenge
    LEFT JOIN estimates e ON e.round=c.round WHERE station=? ORDER BY r.epoch DESC,c.sent DESC,c.round LIMIT ?`,
  id,limit);
  const timeline=stationTimeline(db,id).map(item=>({
    effectiveAt:item.effectiveAt,reference:item.reference,registeredAt:item.createdAt,actor:item.actor
  }));
  return {
    station:id,domain:entry.domain,currentReference:entry.reference,
    minimumError:entry.max_error,disabled:entry.disabled!==null,
    referenceTimeline:timeline,
    observations:samples.map(row=>({
      round:row.round,epoch:row.epoch,status:row.state,roundTrip:row.received===null?null:row.received-row.sent,
      submitted:row.digest!==null,estimate:row.estimate
    }))
  };
}

export function readiness(db,terminal,id,now) {
  const device=existing(db.one("SELECT * FROM endpoints WHERE id=? AND kind='terminal'",word(terminal,'terminal')),
    404,'ENDPOINT_UNKNOWN');
  const round=roundRow(db,hex(id,'round'));
  const item=db.one('SELECT * FROM estimates WHERE round=?',round.id);
  const support=item?estimateSupportView(db,item):null;
  const inactive=support?support.disabledStations:[];
  const blockers=[];
  if(device.disabled!==null)blockers.push('terminal_disabled');
  if(!item)blockers.push('estimate_missing');
  if(round.epoch!==db.epoch || item && item.expires<=now)blockers.push('estimate_expired');
  if(inactive.length>0)blockers.push('estimate_sources_disabled');
  if(item && support && !support.supported && !inactive.length)blockers.push('estimate_reference_unsupported');
  const projected=item && round.epoch===db.epoch?forward(
    {lower:item.low,upper:item.high},elapsed(item.sealed,now)
  ):null;
  return {
    terminal:device.id,round:round.id,eligible:blockers.length===0,blockers,
    retiredSources:inactive,
    referenceSupport:support?{
      supported:support.supported,
      quorum:support.quorum,
      independentReferences:support.independentReferences,
      references:support.references,
      sharedReferences:support.sharedReferences,
      ambiguousSources:support.ambiguousSources
    }:null,
    interval:projected,remainingMs:!item || round.epoch!==db.epoch?0:Math.max(0,item.expires-now)
  };
}
