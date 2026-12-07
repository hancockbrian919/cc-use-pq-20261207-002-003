import assert from 'node:assert/strict';
import test from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fixture,fails } from './fixture.js';
import { verifyArchive,verifyBundle } from '../chronicle/authority/bundle.js';
import { classifyReading } from '../chronicle/authority/reference.js';

function answered(view){
  return new Map(view.sources.filter(s=>s.status==='answered').map(s=>[s.station,s]));
}

test('a registered reference-line change keeps phase-known old and new readings independently counted',async t=>{
  const f=await fixture(t);
  await f.enroll('west','station','rack-d');
  const round=await f.create({quorum:2});
  const oldNorth=await f.challenge(round,'north');
  const oldWest=await f.challenge(round,'west');
  f.advance(3);
  await f.submit(oldNorth);
  f.advance(3);
  await f.submit(oldWest);
  const switchAt=f.tick();
  f.advance(2);
  await f.reference('south','rack-e',switchAt);
  assert.equal((await f.referenceHistory('south')).timeline[0].reference,'rack-e');
  assert.equal((await f.req('audit','endpoints')).find(e=>e.id==='south').currentReference,'rack-e');
  const freshSouth=await f.challenge(round,'south');
  f.advance(3);
  await f.submit(freshSouth);
  const preview=await f.req('watch','rounds/'+round.id+'/preview');
  assert.equal(preview.independentReferences,3);
  assert.deepEqual([...preview.references].sort(),['rack-a','rack-d','rack-e']);
  assert.equal(preview.ambiguousReadings.length,0);
  const sealed=await f.seal(round);
  assert.equal(sealed.estimate.body.evidence.map(e=>e.reference).sort().join(','),
    'rack-a,rack-d,rack-e');
  assert.ok((await f.proof(round)).proof);
});

test('a late answer that straddles the change instant cannot be attributed and cannot reach quorum',async t=>{
  const f=await fixture(t);
  await f.enroll('west','station','rack-d');
  const round=await f.create({quorum:2});
  const north=await f.challenge(round,'north');
  const south=await f.challenge(round,'south');
  const west=await f.challenge(round,'west');
  f.advance(3);
  await f.submit(north);
  const switchAt=f.tick();
  f.advance(1);
  await f.reference('south','rack-a',switchAt);
  f.advance(2);
  await f.submit(south);
  f.advance(3);
  await f.submit(west);
  const preview=await f.req('watch','rounds/'+round.id+'/preview');
  const tagged=answered(preview);
  assert.equal(tagged.get('south').phase,'ambiguous');
  assert.equal(tagged.get('north').phase,'known');
  assert.equal(tagged.get('west').phase,'known');
  assert.equal(preview.independentReferences,2);
  assert.equal(preview.ambiguousReadings[0].station,'south');
  assert.deepEqual(preview.ambiguousReadings[0],
    {station:'south',sent:switchAt-3,received:switchAt+3,before:'rack-b',after:'rack-a'});
  const sealed=await f.seal(round);
  assert.ok(sealed.estimate);
  assert.equal(sealed.estimate.body.evidence.length,2);
  const status=await f.req('watch','rounds/'+round.id);
  assert.equal(status.inputs.find(i=>i.station==='south').phase,'ambiguous');
  const evidence=await f.req('audit','rounds/'+round.id+'/evidence');
  assert.equal(evidence.excludedSamples.length,1);
  assert.equal(evidence.excludedSamples[0].phase,'ambiguous');
  assert.equal(evidence.excludedSamples[0].station,'south');
});

test('two stations merged onto one reference provide only one independent vote even from separate domains',async t=>{
  const f=await fixture(t);
  const round=await f.create({quorum:2});
  const north=await f.challenge(round,'north');
  const south=await f.challenge(round,'south');
  f.advance(2);
  const switchAt=f.tick();
  f.advance(1);
  await f.reference('south','rack-a',switchAt);
  f.advance(2);
  await f.submit(north);
  f.advance(3);
  await f.submit(south);
  const preview=await f.req('watch','rounds/'+round.id+'/preview');
  assert.equal(preview.independentReferences,1);
  assert.deepEqual(preview.references,['rack-a']);
  assert.equal(preview.eligible,false);
  const sealed=await f.seal(round);
  assert.equal(sealed.state,'rejected');
  assert.equal(sealed.reason,'no_quorum_overlap');
  assert.equal(sealed.independentReferences,1);
  await fails(f.proof(round),404,'ESTIMATE_UNKNOWN');
});

test('a backfilled shared reference immediately fences the old estimate but independent rounds continue',async t=>{
  const f=await fixture(t);
  await f.enroll('west','station','rack-d');
  f.advance(50);
  const merged=await f.setClock({},['north','south']);
  const independent=await f.setClock({},['south','west']);
  await f.propose();
  await f.approve('reading');
  const proof=(await f.proof(merged.round)).proof;
  assert.equal((await f.access(proof)).outcome,'admitted');
  const status=await f.req('watch','rounds/'+merged.round.id);
  const southInput=status.inputs.find(i=>i.station==='south');
  const backfillAt=southInput.sent;
  await f.reference('south','rack-a',backfillAt);
  const blocked=await f.req('watch','rounds/'+merged.round.id+'/readiness/bench');
  assert.equal(blocked.eligible,false);
  assert.deepEqual(blocked.blockers,['estimate_reference_unsupported']);
  assert.equal(blocked.referenceSupport.independentReferences,1);
  assert.equal(blocked.referenceSupport.quorum,2);
  assert.deepEqual(blocked.referenceSupport.sharedReferences[0].stations.sort(),
    ['north','south']);
  await assert.rejects(f.proof(merged.round),error=>{
    assert.equal(error.status,410);
    assert.equal(error.message,'ESTIMATE_REFERENCE_UNSUPPORTED');
    assert.equal(error.detail.independentReferences,1);
    return true;
  });
  await fails(f.access(proof,'reading','after-backfill'),410,'ESTIMATE_REFERENCE_UNSUPPORTED');
  assert.equal((await f.req('watch','rounds/'+independent.round.id+'/readiness/bench')).eligible,true);
  const fresh=await f.proof(independent.round);
  assert.equal((await f.access(fresh.proof,'reading','independent-continues')).outcome,'admitted');
  const nextRound=await f.setClock({},['south','west']);
  assert.ok((await f.proof(nextRound.round)).proof);
});

test('historical material still verifies under the sealing basis while the current-issuance reason is exposed',async t=>{
  const f=await fixture(t);
  f.advance(50);
  const merged=await f.setClock({},['north','south']);
  await f.propose();
  await f.approve('reading');
  const proof=(await f.proof(merged.round)).proof;
  const decision=await f.access(proof);
  const evidence=await f.req('audit','rounds/'+merged.round.id+'/evidence');
  const archive=await f.req('audit','proofs/'+proof.body.id+'/archive');
  assert.equal(evidence.basis.length,2);
  assert.deepEqual(evidence.basis.map(entry=>entry.station).sort(),['north','south']);
  assert.ok(evidence.basis.every(entry=>entry.events[0].effectiveAt<=evidence.sealedAt));
  assert.deepEqual(evidence.samples.map(s=>s.phase),['known','known']);
  const offline=verifyArchive(archive,evidence,f.authorityPublic,f.roster);
  assert.equal(offline.status,'historically_verified');
  assert.equal(offline.decision.outcome,'admitted');
  assert.equal(offline.independentReferences,2);
  assert.deepEqual(offline.decision.interval,decision.interval);
  const status=await f.req('watch','rounds/'+merged.round.id);
  const south=status.inputs.find(i=>i.station==='south');
  await f.reference('south','rack-a',south.sent);
  const evidenceAfter=await f.req('audit','rounds/'+merged.round.id+'/evidence');
  const historical=verifyBundle(evidenceAfter,f.authorityPublic,f.roster);
  assert.equal(historical.status,'historically_verified');
  assert.equal(historical.independentReferences,2);
  const readiness=await f.req('watch','rounds/'+merged.round.id+'/readiness/bench');
  assert.equal(readiness.referenceSupport.supported,false);
  assert.deepEqual(readiness.referenceSupport.sharedReferences[0].stations.sort(),
    ['north','south']);
  const ledger=await f.audit();
  assert.ok(ledger.some(e=>e.kind==='reference.backfilled'&&e.data.retroactive===true));
});

test('reference administration is admin-only, ordered and validated, including duplicate prevention',async t=>{
  const f=await fixture(t);
  await fails(f.req('watch','endpoints/north/reference','POST',{reference:'rack-x'}),403,'ROLE_DENIED');
  await fails(f.req('bench','endpoints/north/reference','POST',{reference:'rack-x'}),403,'ROLE_DENIED');
  await fails(f.req('audit','endpoints/missing-station/reference'),404,'ENDPOINT_UNKNOWN');
  await fails(f.reference('north','RACK-UPPER'),422,'INVALID_NAME');
  const enrolled=(await f.req('audit','endpoints')).find(e=>e.id==='north');
  await fails(f.reference('north','rack-z',enrolled.enrolledAt-1),422,'EFFECTIVE_BEFORE_ENROLLMENT');
  f.advance(10);
  const change=await f.reference('north','rack-mid');
  assert.equal(change.retroactive,false);
  await fails(f.reference('north','rack-other',change.effectiveAt),409,'REFERENCE_EVENT_EXISTS');
  await f.reference('north','rack-past',change.effectiveAt+1);
  await f.reference('north','rack-future',f.tick()+100);
  await fails(f.reference('north','rack-order',f.tick()+50),409,'REFERENCE_EVENT_ORDER');
  const history=await f.referenceHistory('north');
  assert.deepEqual(history.timeline.map(e=>e.reference),
    ['rack-future','rack-past','rack-mid','rack-a']);
  assert.equal(history.currentReference,'rack-future');
});

test('reading phase classification only trusts a reference stable across the whole sampling interval',()=>{
  const events=[
    {effectiveAt:100,reference:'old',createdAt:100,actor:'admin'},
    {effectiveAt:200,reference:'new',createdAt:300,actor:'admin'}
  ];
  const db={
    rows(sql,station,at){
      if(!sql.includes('ORDER BY effective_at, seq')) throw new Error('unexpected query');
      return events.filter(e=>e.effectiveAt<=at);
    },
    one(sql,station,at){
      return events.filter(e=>e.effectiveAt<=at).at(-1)??null;
    }
  };
  assert.deepEqual(classifyReading(db,'s1',100,199),{phase:'known',reference:'old',ambiguous:false});
  assert.deepEqual(classifyReading(db,'s1',200,250),{phase:'known',reference:'new',ambiguous:false});
  assert.deepEqual(classifyReading(db,'s1',150,200),
    {phase:'ambiguous',reference:null,ambiguous:true,before:'old',after:'new'});
  assert.deepEqual(classifyReading(db,'s1',199,201),
    {phase:'ambiguous',reference:null,ambiguous:true,before:'old',after:'new'});
});

test('a version-one database migrates by seeding each station reference from its registered domain',async t=>{
  const f=await fixture(t);
  await f.setClock();
  await f.stop();
  const db=new DatabaseSync(f.location);
  db.exec('PRAGMA user_version=1; ALTER TABLE endpoints DROP COLUMN reference; DROP TABLE reference_events;');
  db.close();
  const {start}=await import('../chronicle/main.js');
  const restarted=await start({
    location:f.location,authority:f.authority,auditSecret:f.auditSecret,admin:f.admin
  });
  try{
    const roster=await (await fetch(restarted.url+'/v1/endpoints',{
      headers:{authorization:'Bearer '+f.tokens.admin}
    })).json();
    for(const station of roster.filter(e=>e.kind==='station')){
      assert.equal(station.currentReference,station.domain);
    }
  }finally{
    await restarted.close();
  }
  await f.reopen();
  const round=await f.setClock();
  assert.ok((await f.proof(round.round)).proof);
  assert.equal((await f.req('audit','integrity')).state.readings,4);
});
