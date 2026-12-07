import assert from 'node:assert/strict';
import { fixture,fails } from './fixture.js';
import { verifyArchive,verifyBundle } from '../chronicle/authority/bundle.js';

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

  // Reference-line migration across two trust domains that temporarily share a line.
  await f.enroll('west','station','rack-d');
  const moving=await f.req('watch','rounds','POST',
    {quorum:2,windowMs:3000,maxRtt:100,maxWidth:90});
  const earlySouth=await f.challenge(moving,'south');
  const pendingEast=await f.challenge(moving,'east');
  const pendingWest=await f.challenge(moving,'west');
  // A reading accepted before the documented change remains phase-known.
  f.advance(3);
  await f.submit(earlySouth);
  // The cut is registered before the pending answers arrive; its instant sits
  // inside west's open sampling interval but after south's completed one.
  const change=await f.reference('west','rack-b');
  assert.equal(change.retroactive,false);
  f.advance(2);
  // This old reply straddles the change instant: it cannot be attributed to any phase.
  await f.submit(pendingWest);
  f.advance(3);
  // The independent source answers with a phase-known reading and restores quorum.
  await f.submit(pendingEast);
  const live=await f.req('watch','rounds/'+moving.id+'/preview');
  assert.equal(live.independentReferences,2);
  assert.deepEqual([...live.references].sort(),['rack-b','rack-c']);
  assert.equal(live.ambiguousReadings.length,1);
  assert.equal(live.ambiguousReadings[0].station,'west');
  const sealedMigration=await f.operator().seal(moving.id);
  assert.deepEqual(sealedMigration.estimate.body.evidence.map(e=>e.station).sort(),['east','south']);
  const migrationEvidence=await f.req('audit','rounds/'+moving.id+'/evidence');
  assert.equal(migrationEvidence.excludedSamples.length,1);
  assert.equal(migrationEvidence.excludedSamples[0].phase,'ambiguous');
  assert.equal(verifyBundle(migrationEvidence,f.authorityPublic,f.roster).independentReferences,2);

  // Backfill a previously undocumented merge onto the line west now shares: the estimate loses support.
  const merged=await f.setClock({},['east','west']);
  const mergedStatus=await f.req('watch','rounds/'+merged.round.id);
  const eastSent=mergedStatus.inputs.find(i=>i.station==='east').sent;
  await f.reference('east','rack-b',eastSent);
  await fails(f.proof(merged.round),410,'ESTIMATE_REFERENCE_UNSUPPORTED');
  const blocked=await f.req('watch','rounds/'+merged.round.id+'/readiness/bench');
  assert.equal(blocked.referenceSupport.supported,false);
  assert.equal(blocked.referenceSupport.independentReferences,1);
  // Rounds whose evidence stays independent remain usable and obtain a real admission.
  await f.enroll('relay','station','rack-e');
  const supported=await f.setClock({},['south','relay']);
  const admission=(await f.proof(supported.round)).proof;
  const decided=await f.access(admission,'open','migration-admission');
  assert.equal(decided.outcome,'admitted');
  assert.equal(decided.epoch,f.epoch());

  const report=await f.req('audit','integrity');
  assert.equal(report.state.decisions,4);
  console.log(JSON.stringify({previousEpoch:estimate.body.epoch,currentEpoch:f.epoch(),
    original:checked.decision.outcome,boundary:'uncertain_overlap',historical:checked.status,
    migration:{
      references:live.references,
      ambiguous:live.ambiguousReadings.map(item=>item.station),
      sealedStations:sealedMigration.estimate.body.evidence.map(item=>item.station),
      backfenced:blocked.referenceSupport.sharedReferences,
      admission:decided.outcome
    },
    ledger:report},null,2));
}finally{
  await cleanup();
}
