import { log } from './audit.js';
import { existing, must, numeric, shape, word } from '../input.js';

function referenceName(value, field = 'reference') {
  return word(value, field);
}

export function stationTimeline(db, station) {
  return db.rows(
    'SELECT effective_at AS effectiveAt, reference, created_at AS createdAt, actor ' +
    'FROM reference_events WHERE station=? ORDER BY effective_at, seq',
    station
  );
}

export function activeReference(db, station, at) {
  const row = db.one(
    'SELECT reference FROM reference_events WHERE station=? AND effective_at<=? ' +
    'ORDER BY effective_at DESC, seq DESC LIMIT 1',
    station, at
  );
  return row?.reference ?? null;
}

/**
 * A reading is only attributable to one reference phase when the station's
 * reference is identical across the whole challenge/response interval. If a
 * documented change becomes effective anywhere inside [sent, received], the
 * exact sampling instant cannot be attributed to a phase: the reading is
 * retained as historical material but can never help reach the quorum.
 */
export function classifyReading(db, station, sent, received) {
  const atStart = activeReference(db, station, sent);
  const atEnd = activeReference(db, station, received);
  if (atStart !== null && atStart === atEnd) {
    return { phase: 'known', reference: atStart, ambiguous: false };
  }
  return {
    phase: 'ambiguous',
    reference: null,
    ambiguous: true,
    before: atStart,
    after: atEnd
  };
}

export function initialReference(db, id, reference, now, actor = 'admin') {
  const name = referenceName(reference);
  db.write(
    'INSERT INTO reference_events(station,effective_at,reference,created_at,actor) VALUES (?,?,?,?,?)',
    id, now, name, now, actor
  );
  db.write('UPDATE endpoints SET reference=? WHERE id=?', name, id);
  return name;
}

export function recordReferenceChange(ctx, actor, stationId, input, now) {
  const { db, auditKey } = ctx;
  shape(input, ['reference'], ['effectiveAt']);
  const station = existing(
    db.one("SELECT * FROM endpoints WHERE id=? AND kind='station'", word(stationId, 'station')),
    404, 'ENDPOINT_UNKNOWN'
  );
  const reference = referenceName(input.reference);
  const effectiveAt = input.effectiveAt === undefined ? now : numeric(input.effectiveAt, 'effectiveAt');
  const timeline = stationTimeline(db, station.id);
  must(timeline.length > 0, 500, 'REFERENCE_TIMELINE_MISSING');
  must(effectiveAt >= timeline[0].effectiveAt, 422, 'EFFECTIVE_BEFORE_ENROLLMENT');
  must(
    !db.one('SELECT 1 FROM reference_events WHERE station=? AND effective_at=?', station.id, effectiveAt),
    409, 'REFERENCE_EVENT_EXISTS'
  );
  if (effectiveAt >= now) {
    const latest = timeline.at(-1).effectiveAt;
    must(effectiveAt > latest, 409, 'REFERENCE_EVENT_ORDER');
  }
  db.write(
    'INSERT INTO reference_events(station,effective_at,reference,created_at,actor) VALUES (?,?,?,?,?)',
    station.id, effectiveAt, reference, now, actor.id
  );
  db.write('UPDATE endpoints SET reference=? WHERE id=?', reference, station.id);
  const retroactive = effectiveAt < now;
  log(db, auditKey, now, actor.id, retroactive ? 'reference.backfilled' : 'reference.changed', station.id, {
    reference,
    effectiveAt,
    retroactive,
    priorReference: timeline.at(-1).reference
  });
  return {
    station: station.id,
    reference,
    effectiveAt,
    registeredAt: now,
    retroactive,
    repeated: false
  };
}

export function referenceHistory(ctx, station, limit) {
  const { db } = ctx;
  const entry = existing(
    db.one("SELECT id,domain,reference FROM endpoints WHERE id=? AND kind='station'", word(station, 'station')),
    404, 'ENDPOINT_UNKNOWN'
  );
  numeric(limit, 'limit', 1, 200);
  const timeline = db.rows(
    'SELECT effective_at AS effectiveAt, reference, created_at AS registeredAt, actor ' +
    'FROM reference_events WHERE station=? ORDER BY effective_at DESC, seq DESC LIMIT ?',
    station, limit
  );
  return {
    station: entry.id,
    domain: entry.domain,
    currentReference: entry.reference,
    timeline
  };
}

/**
 * Re-derive whether a sealed estimate still rests on quorum independent
 * references under the reference-line timeline that is registered now.
 */
export function estimateSupport(db, estimate) {
  const body = JSON.parse(estimate.envelope).body;
  const groups = new Map();
  const ambiguous = [];
  for (const source of body.evidence) {
    const classification = classifyReading(db, source.station, source.sent, source.received);
    if (classification.ambiguous) {
      ambiguous.push({
        station: source.station,
        sent: source.sent,
        received: source.received,
        before: classification.before,
        after: classification.after
      });
      continue;
    }
    const list = groups.get(classification.reference) ?? [];
    list.push({
      station: source.station,
      reference: classification.reference,
      taggedReference: source.reference ?? null
    });
    groups.set(classification.reference, list);
  }
  const shared = [...groups.values()]
    .filter(list => list.length > 1)
    .map(list => ({ reference: list[0].reference, stations: list.map(item => item.station) }));
  const independentReferences = groups.size;
  const supported = ambiguous.length === 0 && independentReferences >= body.quorum;
  return {
    supported,
    quorum: body.quorum,
    independentReferences,
    references: [...groups.keys()].sort(),
    sharedReferences: shared,
    ambiguousSources: ambiguous
  };
}

/**
 * Intervals grouped by the reference that actually backed the sampling.
 * A group only contributes where every member's evidence overlaps: the
 * shared clock cannot provide two independent votes anywhere else.
 */
export function referenceGroups(knownSamples) {
  const groups = new Map();
  for (const sample of knownSamples) {
    const list = groups.get(sample.reference) ?? [];
    list.push(sample);
    groups.set(sample.reference, list);
  }
  const intervals = [];
  for (const [reference, list] of groups) {
    let lower = -Infinity;
    let upper = Infinity;
    for (const item of list) {
      lower = Math.max(lower, item.lower);
      upper = Math.min(upper, item.upper);
    }
    if (upper < lower) continue;
    intervals.push({ reference, lower, upper, stations: list.map(item => item.station) });
  }
  return intervals;
}
