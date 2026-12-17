'use strict';
// ══════════════════════════════════════════════════════════════════════════════════════════════════════════════
// history_capacity.js  -  Capacity planning from STORED HISTORY (used by history_store.js AND history_store_postgres.js)
//
// The two stores only load the saved snapshots (Oracle table or PostgreSQL table) and hand them to analyze() below, so the
// numbers are IDENTICAL whichever storage is selected. Nothing here touches a database: it is plain maths on saved snapshots.
//
// INPUT  (series = arrays of { ts:ms, data:<panel response> }, oldest first)
//   capacity-snapshot  the compact snapshot written by GET /api/oracle/capacity-snapshot (tablespaces WITH MAXSIZE / autoextend, TEMP,
//                      SGA / PGA / sessions / processes / CPU per RAC instance, ASM, FRA, archive + backup volume, datafile count)
//   tablespaces        older panel history - used ONLY to extend the used-space trend back in time before the first capacity-snapshot
//   dataguard          lag / gap history (DR)
// METHOD
//   growth/day = the HIGHER of  Theil-Sen slope (robust to one-off purges / loads)  ,  least-squares slope  ,  slope of the recent 40 % of the period
//   (capacity planning must not under-estimate).  A trend needs >= 3 different days of data; otherwise NO forecast is shown (never invented).
//   memory / sessions / CPU use Usual High and PEAK of the saved snapshots (not the average).  Headroom (default 30 %) is added on top of the horizon forecast.
// ══════════════════════════════════════════════════════════════════════════════════════════════════════════════
const DAY = 86400000;
const PANELS = ['capacity-snapshot', 'tablespaces', 'dataguard'];
const SNAP_PANEL = 'capacity-snapshot';

// ── small helpers ──
const isNum = v => typeof v === 'number' && isFinite(v);
const num = v => { if (v === null || v === undefined || v === '') return null; if (typeof v === 'number') return isFinite(v) ? v : null; const n = Number(String(v).replace(/[, ]/g, '')); return isFinite(n) ? n : null; };
const rnd = (v, d) => (v === null || v === undefined || !isFinite(v)) ? null : Math.round(v * Math.pow(10, d === undefined ? 2 : d)) / Math.pow(10, d === undefined ? 2 : d);
const median = a => { if (!a.length) return null; const s = a.slice().sort((x, y) => x - y), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
const pct = (a, p) => { if (!a.length) return null; const s = a.slice().sort((x, y) => x - y); const i = Math.min(s.length - 1, Math.max(0, Math.ceil(p / 100 * s.length) - 1)); return s[i]; };
function stats(arr) {
  const a = arr.filter(isNum); if (!a.length) return null;
  return { n: a.length, now: a[a.length - 1], avg: a.reduce((s, x) => s + x, 0) / a.length, p50: pct(a, 50), p95: pct(a, 95), max: Math.max.apply(null, a), min: Math.min.apply(null, a) };
}
const ds = (arr, n) => { n = n || 160; if (arr.length <= n) return arr; const out = [], step = (arr.length - 1) / (n - 1); for (let i = 0; i < n; i++) out.push(arr[Math.round(i * step)]); return out; };
const gb = v => rnd(v, 2);
// downsample for PEAK lines: keep the highest value of each bucket so that spikes are not lost
const dsMax = (arr, n) => { if (arr.length <= n) return arr; const out = [], size = arr.length / n; for (let i = 0; i < n; i++) out.push(arr.slice(Math.floor(i * size), Math.floor((i + 1) * size)).reduce((a, b) => b[1] > a[1] ? b : a)); return out; };
const dayOf = ts => Math.floor(ts / DAY);

// per-day values of a [{ts,v}] series. agg: 'max' | 'last' | 'min'
function daily(pts, agg) {
  const m = new Map();
  for (const p of pts) {
    if (!isNum(p.v)) continue;
    const d = dayOf(p.ts), c = m.get(d);
    if (!c) m.set(d, { day: d, ts: p.ts, v: p.v });
    else if (agg === 'max' ? p.v > c.v : agg === 'min' ? p.v < c.v : p.ts >= c.ts) { c.v = p.v; c.ts = p.ts; }
  }
  return [...m.values()].sort((a, b) => a.day - b.day);
}
function theilSen(xy) {
  const s = [];
  for (let i = 0; i < xy.length; i++) for (let j = i + 1; j < xy.length; j++) { const dx = xy[j].x - xy[i].x; if (dx > 0) s.push((xy[j].y - xy[i].y) / dx); }
  return s.length ? median(s) : 0;
}
function ols(xy) {
  const n = xy.length; if (n < 2) return { slope: 0, r2: 0 };
  const sx = xy.reduce((s, p) => s + p.x, 0), sy = xy.reduce((s, p) => s + p.y, 0), sxx = xy.reduce((s, p) => s + p.x * p.x, 0), sxy = xy.reduce((s, p) => s + p.x * p.y, 0), syy = xy.reduce((s, p) => s + p.y * p.y, 0);
  const den = n * sxx - sx * sx; if (!den) return { slope: 0, r2: 0 };
  const slope = (n * sxy - sx * sy) / den, ssT = syy - sy * sy / n, ssR = ssT - slope * (sxy - sx * sy / n);
  return { slope, r2: ssT > 1e-12 ? Math.max(0, Math.min(1, 1 - ssR / ssT)) : 1 };
}
const TREND_MODE = 'balanced';   // 'balanced' | 'conservative'  (see trend())
// growth trend of a [{ts,v}] series. Needs >= 3 different days. plan = growth per day to PLAN with (never negative)
function trend(pts, agg) {
  const d = daily(pts, agg || 'max'), n = d.length;
  if (n < 3) return { ok: false, days: n, reason: n === 0 ? 'no data' : 'only ' + n + ' day(s) of data - at least 3 different days are needed for a trend' };
  const b = d[0].day, xy = d.map(p => ({ x: p.day - b, y: p.v }));
  const ts = theilSen(xy), fit = ols(xy), recentK = Math.max(5, Math.ceil(n * 0.4)), recent = n >= 8 ? theilSen(xy.slice(-recentK)) : null;
  const conf = n >= 14 && fit.r2 >= 0.8 ? 'high' : n >= 7 && fit.r2 >= 0.5 ? 'medium' : 'low';
  // TREND_MODE 'balanced' (default): plan with the most reliable estimator for the amount of history we really have, so a few noisy days cannot create a huge fake growth.
  //   low confidence (< 7 days or a scattered series) -> Theil-Sen (median slope, ignores spikes); medium -> max(Theil-Sen, OLS); high (>= 14 days, r2 >= 0.8) -> max of all three.
  // TREND_MODE 'conservative' = the old rule: always the highest of the three slopes (can over-estimate on short / noisy history).
  let plan = TREND_MODE === 'conservative' ? Math.max(0, ts, fit.slope, recent === null ? 0 : recent)
    : conf === 'high' ? Math.max(0, ts, fit.slope, recent === null ? 0 : recent) : conf === 'medium' ? Math.max(0, ts, fit.slope) : Math.max(0, ts);
  // ONE-OFF JUMP guard: on short history, a single big step (a bulk load, an import, a one-time rebuild) is not a growth RATE.
  // If one day-to-day jump is >= 60 % of the whole rise, it is reported separately and the plan uses the growth of the remaining days.
  let oneOff = null;
  if (TREND_MODE !== 'conservative' && n >= 3) {
    let mj = 0, mi = -1; for (let i = 1; i < n; i++) { const df = xy[i].y - xy[i - 1].y; if (df > mj) { mj = df; mi = i; } }
    const total = xy[n - 1].y - xy[0].y, spanAll = xy[n - 1].x - xy[0].x;
    if (mi > 0 && total > 0 && mj / total >= 0.6) { const spanRest = spanAll - (xy[mi].x - xy[mi - 1].x); oneOff = { gb: mj, day: d[mi].day }; plan = spanRest > 0 ? Math.max(0, (total - mj) / spanRest) : 0; }
  }
  const span = xy[n - 1].x - xy[0].x, endpoint = span > 0 ? (d[n - 1].v - d[0].v) / span : 0;    // plain first -> last change per day: a number anyone can verify by hand
  return { ok: true, days: n, span: xy[n - 1].x - xy[0].x, endpoint, oneOff, theilSen: ts, ols: fit.slope, recent, plan, r2: fit.r2, conf, first: d[0].v, last: d[n - 1].v, shrinking: ts < 0 && fit.slope < 0 };
}
const trendOut = t => t && t.ok ? { ok: true, days: t.days, spanDays: t.span, firstGb: rnd(t.first, 2), lastGb: rnd(t.last, 2), endpointPerDay: rnd(t.endpoint, 3), oneOffJumpGb: t.oneOff ? rnd(t.oneOff.gb, 2) : null, oneOffDay: t.oneOff ? t.oneOff.day * DAY : null, perDay: rnd(t.plan, 3), theilSen: rnd(t.theilSen, 3), ols: rnd(t.ols, 3), recent: t.recent === null ? null : rnd(t.recent, 3), r2: rnd(t.r2, 2), confidence: t.conf, shrinking: t.shrinking } : { ok: false, reason: t ? t.reason : 'no data', days: t ? t.days : 0 };
function parseLag(s) {
  if (s === null || s === undefined) return null;
  const m = /([+-]?)\s*(\d+)\s+(\d+):(\d+):(\d+)/.exec(String(s)); if (!m) return null;
  const v = (+m[2]) * 86400 + (+m[3]) * 3600 + (+m[4]) * 60 + (+m[5]); return m[1] === '-' ? -v : v;
}
const sevRank = { critical: 3, warning: 2, info: 1, ok: 0 };
const worst = (a, b) => (sevRank[a] || 0) >= (sevRank[b] || 0) ? a : b;
const fmtGb = v => v === null || v === undefined ? '-' : (Math.abs(v) >= 1024 ? (v / 1024).toFixed(2) + ' TB' : v.toFixed(2) + ' GB');
const fmtDays = d => d === null || d === undefined ? 'no growth seen' : d > 3650 ? '> 10 years' : d >= 365 ? (d / 365).toFixed(1) + ' years' : d >= 60 ? Math.round(d / 30) + ' months' : Math.round(d) + ' days';

// severity from "% of limit used" and "days until full"
function sevOf(pctUsed, days, w, c) { // w / c = pct thresholds (default 85 / 95)
  w = w || 85; c = c || 95;
  if ((pctUsed !== null && pctUsed >= c) || (days !== null && days !== undefined && days <= 30)) return 'critical';
  if ((pctUsed !== null && pctUsed >= w) || (days !== null && days !== undefined && days <= 90)) return 'warning';
  return 'ok';
}

// ══ main ══════════════════════════════════════════════════════════════════════════════════════════════════════
// input = { series:{...}, peers:[...], opts:{ days, horizon, headroom, now, retentionDays, intervalMin, scope, backend } }
function analyze(input) {
  const S = input.series || {}, o = input.opts || {}, now = o.now || Date.now();
  const days = o.days || 30, H = o.horizon || 90, hr = (o.headroom === undefined ? 30 : o.headroom) / 100, mult = 1 + hr;
  const cap = (S[SNAP_PANEL] || []).filter(x => x && x.data && typeof x.data === 'object').sort((a, b) => a.ts - b.ts);
  const legacy = (S.tablespaces || []).filter(x => x && Array.isArray(x.data)).sort((a, b) => a.ts - b.ts);
  const dgs = (S.dataguard || []).filter(x => x && x.data && typeof x.data === 'object').sort((a, b) => a.ts - b.ts);
  const warnings = [], recs = [];
  const rec = (severity, area, title, detail, action, kind, where) => recs.push({ severity, area, title, detail: detail || '', action: action || '', kind: kind || null, where: where || null });
  const firstCapTs = cap.length ? cap[0].ts : Infinity;
  const last = cap.length ? cap[cap.length - 1].data : null;

  // ───────── data quality ─────────
  const allTs = cap.map(x => x.ts).concat(legacy.filter(x => x.ts < firstCapTs).map(x => x.ts)).sort((a, b) => a - b);
  const firstTs = allTs.length ? allTs[0] : null, lastTs = allTs.length ? allTs[allTs.length - 1] : null;
  const covered = firstTs === null ? 0 : (lastTs - firstTs) / DAY;
  const gaps = []; const capTs = cap.map(x => x.ts);
  const gapIv = median(capTs.slice(1).map((t, i) => t - capTs[i])) || (o.intervalMin ? o.intervalMin * 60000 : 0);
  const gapLimit = Math.max(4 * gapIv, 3 * 3600000);
  for (let i = 1; i < capTs.length; i++) if (capTs[i] - capTs[i - 1] > gapLimit) gaps.push({ from: capTs[i - 1], to: capTs[i], hours: rnd((capTs[i] - capTs[i - 1]) / 3600000, 1) });
  const quality = { requestedDays: days, coveredDays: rnd(covered, 1), snapshots: cap.length, legacySnapshots: legacy.length, firstTs, lastTs, intervalMin: gapIv ? rnd(gapIv / 60000, 0) : null,
    gaps: gaps.length, longestGapHours: gaps.length ? Math.max.apply(null, gaps.map(g => g.hours)) : 0, notes: [], level: 'good' };
  if (!cap.length && !legacy.length) { quality.level = 'insufficient'; quality.notes.push('No saved history was found for this database / container in the selected period. Tick the database in History Manager -> Databases to store, make sure the collector is ON, and wait for snapshots.'); }
  else {
    if (!cap.length) quality.notes.push('The new "capacity-snapshot" panel has not been collected yet (it is added by this version; the collector writes it automatically every ~15 min). Until then only the older Storage / Tablespaces history is analysed - MAXSIZE, memory, CPU, ASM, FRA and RAC details need the new snapshots.');
    else if (cap.length < 12) quality.notes.push('Only ' + cap.length + ' capacity snapshot(s) so far - memory / CPU figures are the latest values, not yet a reliable peak.');
    if (covered < 3) { quality.level = 'insufficient'; quality.notes.push('Only ' + rnd(covered, 1) + ' day(s) of history in this period: growth trends need at least 3 different days, so NO forecast is shown yet (current values and limits are still checked).'); }
    else if (covered < Math.min(7, days * 0.5) || covered < days * 0.5) { quality.level = 'limited'; quality.notes.push('History covers ' + rnd(covered, 1) + ' day(s) of the ' + days + ' requested - forecasts are based on that shorter period.'); }
    if (o.retentionDays && days > o.retentionDays) { if (quality.level === 'good') quality.level = 'limited'; quality.notes.push('History is kept for ' + o.retentionDays + ' days (HISTORY_RETENTION_DAYS) - older data is deleted, so ' + days + ' days can never be fully analysed. Raise HISTORY_RETENTION_DAYS (and HISTORY_MAX_MB) to keep more.'); }
    if (gaps.length) { if (quality.level === 'good' && gaps.length > 3) quality.level = 'limited'; quality.notes.push(gaps.length + ' gap(s) in the collection (longest ' + quality.longestGapHours + ' h) - collector stopped / server down / database unreachable at those times.'); }
    if (legacy.some(x => x.ts < firstCapTs) && cap.length) quality.notes.push('The used-space trend was extended back in time with the older Storage / Tablespaces history (before the first capacity-snapshot).');
  }
  const trendOK = covered >= 3;

  // ───────── meta ─────────
  const meta = { dbName: last ? last.dbName || null : null, dbUniqueName: last ? last.dbUniqueName || null : null, container: last ? last.container || null : null, role: last ? last.role || null : null, openMode: last ? last.openMode || null : null,
    isRAC: !!(last && last.isRAC), instanceCount: last && Array.isArray(last.instances) ? last.instances.length : 0, version: last ? last.version || null : null, snapshotAgeMin: last ? Math.round((now - cap[cap.length - 1].ts) / 60000) : null };
  if (!meta.role && dgs.length) meta.role = dgs[dgs.length - 1].data.role || null;
  const isStandby = /STANDBY/i.test(meta.role || '');

  // ═════════════════════════ STORAGE ═════════════════════════
  const storage = { tablespaces: [], temp: [], asm: [], fra: null, physical: null, datafiles: null, data: null, backup: null, archive: null, osLocations: [], limited: false };
  try {
    // ---- permanent / undo tablespaces: cap snapshots + older "tablespaces" panel history before the first cap snapshot ----
    const tsMap = new Map();     // name -> { contents, pts:[{ts,used,alloc,max,auto}] }
    const addTs = (name, contents, p) => { let e = tsMap.get(name); if (!e) { e = { contents, pts: [] }; tsMap.set(name, e); } if (contents && contents !== 'LEGACY') e.contents = contents; e.pts.push(p); };
    const tempNames = new Set(cap.flatMap(x => (x.data.temp || []).map(t => t.name)));
    for (const s of legacy) {
      if (s.ts >= firstCapTs) break;
      for (const r of s.data) {
        const name = r && (r.TABLESPACE_NAME || r.tablespace_name); if (!name) continue;
        if (tempNames.has(name) || (/(^|_)TEMP/i.test(name) && !cap.length)) continue;     // TEMP is measured differently (sort segment) - only the capacity-snapshot has it reliably
        const used = num(r.USED_GB), alloc = num(r.SIZE_GB); if (used === null || alloc === null) continue;
        addTs(name, /^UNDO/i.test(name) ? 'UNDO' : 'LEGACY', { ts: s.ts, used, alloc, max: null, auto: null });
      }
    }
    for (const s of cap) for (const t of (s.data.tablespaces || [])) { if (!t || !t.name || !isNum(num(t.used_gb))) continue; addTs(t.name, String(t.contents || 'PERMANENT').toUpperCase(), { ts: s.ts, used: num(t.used_gb), alloc: num(t.alloc_gb), max: num(t.max_gb), auto: t.autoext === undefined ? null : !!t.autoext }); }
    // ---- long-term growth from AWR (month-end used space sent by the agent when Diagnostics Pack is available) ----
    // When AWR covers a longer period than our own saved snapshots, ITS growth is the better basis (months, not a few days that may contain one bulk load).
    // It is applied to EVERYTHING that is derived from growth: the headline, every permanent tablespace (proportions kept), the places (mount points / disk groups) and the forecast chart.
    let awrPerDay = null, awrInfo = null, gScale = 1, awrWhy = '';
    {
      const aw = (Array.isArray(last && last.awr_monthly) ? last.awr_monthly : []).map(m => ({ month: m.month, ts: Date.parse(m.snap_time), used: num(m.used_gb), alloc: num(m.alloc_gb) })).filter(m => isFinite(m.ts) && m.used !== null).sort((a, b) => a.ts - b.ts);
      if (aw.length >= 2) {
        const f = aw[0], l = aw[aw.length - 1], spanD = (l.ts - f.ts) / DAY;
        if (spanD >= 7 && spanD > covered) {
          awrPerDay = Math.max(0, (l.used - f.used) / spanD);
          awrInfo = { source: 'AWR (month-end snapshots)', confidence: spanD >= 90 ? 'high' : spanD >= 30 ? 'medium' : 'low', spanDays: rnd(spanD, 0), firstGb: rnd(f.used, 2), lastGb: rnd(l.used, 2), firstMonth: f.month, lastMonth: l.month, perDayGb: rnd(awrPerDay, 3), perMonthGb: rnd(awrPerDay * 30, 1),
            months: aw.map((m, i) => ({ month: m.month, usedGb: rnd(m.used, 2), allocGb: m.alloc === null ? null : rnd(m.alloc, 2), growthGb: i ? rnd(m.used - aw[i - 1].used, 2) : null })) };
          let sumPlan = 0;
          for (const [, e] of tsMap) { if (e.contents === 'UNDO') continue; const t = trend(e.pts.slice().sort((a, b) => a.ts - b.ts).map(p => ({ ts: p.ts, v: p.used })), 'max'); if (t.ok && t.plan > 0) sumPlan += t.plan; }
          if (sumPlan > 0) gScale = awrPerDay / sumPlan;
        } else awrWhy = 'AWR has only ' + rnd(spanD, 1) + ' day(s) between its first and last month-end' + (spanD <= covered ? ' (not longer than the ' + rnd(covered, 1) + ' day(s) of saved snapshots)' : ' (7 days are needed)') + '.';
      } else if (Array.isArray(last && last.awr_monthly)) awrWhy = 'AWR returned ' + last.awr_monthly.length + ' month(s) of used-space history - at least 2 are needed.';
      else awrWhy = 'the latest saved capacity snapshot has no AWR data (the updated server.js must be running and a NEW snapshot must have been collected after it - about 15 min).';
      const sw = (Array.isArray(last && last.warnings) ? last.warnings : []).filter(w => /^awr monthly used space/i.test(String(w)));
      if (sw.length) awrWhy = 'the AWR query failed on the database -> ' + sw[0] + ' (the agent user needs SELECT on DBA_HIST_SNAPSHOT / DBA_HIST_TBSPC_SPACE_USAGE, and a Diagnostics Pack license).';
      if (!awrInfo && awrWhy) { const msg = 'Growth per month is estimated from the short saved history only, not from AWR: ' + awrWhy; quality.notes.push(msg); warnings.push(msg); }
    }
    const sumByTs = new Map();
    for (const [name, e] of tsMap) {
      const pts = e.pts.sort((a, b) => a.ts - b.ts), cur = pts[pts.length - 1], isUndo = e.contents === 'UNDO';
      const auto = cur.auto === null ? null : cur.auto, maxKnown = cur.max !== null && cur.max > 0;
      const limit = (auto && maxKnown && cur.max > cur.alloc) ? cur.max : cur.alloc;       // the real ceiling: MAXSIZE when autoextend is on, else what is allocated
      const used = cur.used, pctNow = limit > 0 ? used / limit * 100 : null;
      const tr = isUndo ? { ok: false, days: 0, reason: 'UNDO usage is cyclic (retention) - judged by its peak, not by a trend' } : trend(pts.map(p => ({ ts: p.ts, v: p.used })), 'max');
      const g = tr.ok ? tr.plan * (isUndo ? 1 : gScale) : null;
      const daysToLimit = g > 0 ? Math.max(0, (limit - used) / g) : null, daysToAlloc = g > 0 && auto ? Math.max(0, (cur.alloc - used) / g) : null;
      const proj = g === null ? null : { d30: gb(used + g * 30), d90: gb(used + g * 90), d180: gb(used + g * 180), d365: gb(used + g * 365), horizon: gb(used + g * H) };
      let peakUsed = used; if (isUndo) peakUsed = Math.max.apply(null, pts.map(p => p.used));
      const need = isUndo ? peakUsed * mult : (g === null ? used * mult : (used + g * H) * mult);
      const sev = sevOf(isUndo ? (limit > 0 ? peakUsed / limit * 100 : null) : pctNow, isUndo ? null : daysToLimit);
      const notes = [];
      if (e.contents === 'LEGACY' || !cap.length) notes.push('MAXSIZE / autoextend unknown (older history only) - limit taken as allocated size');
      if (auto === false && cur.alloc > 0) notes.push('autoextend OFF: full when used reaches ' + fmtGb(cur.alloc));
      if (tr.ok && tr.shrinking) notes.push('usage is shrinking (purge / shrink) - no growth planned');
      if (!tr.ok && !isUndo) notes.push(tr.reason);
      let action = '';
      if (sev !== 'ok') { const add = Math.max(0, need - limit); action = add > 0 ? (auto ? 'Raise MAXSIZE / add datafile(s): about +' + fmtGb(add) + ' to reach ' + fmtGb(need) + ' (forecast for ' + H + ' days + ' + Math.round(hr * 100) + '% headroom). Check free space on the disk group / filesystem first.' : 'Add datafile(s) or resize: about +' + fmtGb(add) + ' to reach ' + fmtGb(need) + ' (forecast for ' + H + ' days + ' + Math.round(hr * 100) + '% headroom).') : 'Review the growth of this tablespace.'; }
      storage.tablespaces.push({ name, contents: e.contents === 'LEGACY' ? 'PERMANENT' : e.contents, usedGb: gb(used), allocGb: gb(cur.alloc), maxGb: gb(cur.max), limitGb: gb(limit), autoextend: auto, pctOfLimit: rnd(pctNow, 1), peakUsedGb: gb(peakUsed),
        growthPerDayGb: g === null ? null : rnd(g, 3), trend: trendOut(tr), daysToLimit: daysToLimit === null ? null : rnd(daysToLimit, 0), daysToAllocFull: daysToAlloc === null ? null : rnd(daysToAlloc, 0),
        projectedGb: proj, recommendedLimitGb: gb(need), extraNeededGb: gb(Math.max(0, need - limit)), severity: sev, notes, points: ds(pts.map(p => [p.ts, rnd(p.used, 3)]), 90) });
      if (sev !== 'ok') rec(sev, 'Storage', 'Tablespace ' + name + ' - ' + (pctNow === null ? '' : rnd(pctNow, 0) + '% of its limit' + (daysToLimit !== null ? ', full in ~' + fmtDays(daysToLimit) : '')), 'Used ' + fmtGb(used) + ' of ' + fmtGb(limit) + (g ? ' | growth ' + fmtGb(g) + '/day (' + (tr.conf || '') + ' confidence)' : ''), action);
      if (!isUndo) for (const p of pts) sumByTs.set(p.ts, (sumByTs.get(p.ts) || 0) + p.used);
    }
    storage.tablespaces.sort((a, b) => (sevRank[b.severity] - sevRank[a.severity]) || ((a.daysToLimit === null ? 1e9 : a.daysToLimit) - (b.daysToLimit === null ? 1e9 : b.daysToLimit)) || ((b.pctOfLimit || 0) - (a.pctOfLimit || 0)));
    // ---- total data growth (sum of all permanent tablespaces per snapshot) ----
    const sumPts = [...sumByTs.entries()].sort((a, b) => a[0] - b[0]).map(([ts, v]) => ({ ts, v }));
    // a snapshot where fewer tablespaces than usual were present (tablespace added / dropped) would make the sum jump: only snapshots with the commonest tablespace count are used
    const cnt = new Map(); for (const [name, e] of tsMap) if (e.contents !== 'UNDO') for (const p of e.pts) cnt.set(p.ts, (cnt.get(p.ts) || 0) + 1);
    const mode = (() => { const f = new Map(); for (const c of cnt.values()) f.set(c, (f.get(c) || 0) + 1); let b = null, bn = 0; for (const [k, v] of f) if (v > bn) { b = k; bn = v; } return b; })();
    const sumUse = mode === null ? sumPts : sumPts.filter(p => cnt.get(p.ts) === mode);
    const dt = trend(sumUse, 'max'), dNow = sumPts.length ? sumPts[sumPts.length - 1].v : null;
    storage.data = { usedGb: gb(dNow), trend: trendOut(dt), growthPerDayGb: dt.ok ? rnd(dt.plan, 3) : null, projectedHorizonGb: dt.ok && dNow !== null ? gb(dNow + dt.plan * H) : null, recommendedGb: dt.ok && dNow !== null ? gb((dNow + dt.plan * H) * mult) : (dNow !== null ? gb(dNow * mult) : null),
      growthPerMonthGb: dt.ok ? rnd(dt.plan * 30, 1) : null, points: ds(sumUse.map(p => [p.ts, rnd(p.v, 2)]), 160) };
    if (awrInfo) {
      storage.data.awr = Object.assign({ replacedSavedGrowthPerMonthGb: storage.data.growthPerMonthGb }, awrInfo);
      storage.data.growthPerDayGb = rnd(awrPerDay, 3); storage.data.growthPerMonthGb = rnd(awrPerDay * 30, 1);
      if (dNow !== null) { storage.data.projectedHorizonGb = gb(dNow + awrPerDay * H); storage.data.recommendedGb = gb((dNow + awrPerDay * H) * mult); }
    }
    // ---- TEMP ----
    const tmap = new Map();
    for (const s of cap) for (const t of (s.data.temp || [])) { if (!t || !t.name) continue; if (!tmap.has(t.name)) tmap.set(t.name, []); tmap.get(t.name).push({ ts: s.ts, used: num(t.used_gb), alloc: num(t.alloc_gb), max: num(t.max_gb), hw: num(t.max_used_gb) }); }
    for (const [name, pts] of tmap) {
      const cur = pts[pts.length - 1], us = stats(pts.map(p => p.used)), limit = cur.max && cur.max > cur.alloc ? cur.max : cur.alloc;
      const peakPct = limit > 0 && us ? us.max / limit * 100 : null, tr = trend(pts.map(p => ({ ts: p.ts, v: p.used })), 'max');
      const projPeak = tr.ok && us ? us.max + tr.plan * H : (us ? us.max : null), hwS = stats(pts.map(p => p.hw)), need = projPeak === null ? null : Math.max(projPeak, hwS ? hwS.max : 0) * mult;
      const sev = peakPct === null ? 'ok' : peakPct >= 95 ? 'critical' : peakPct >= 80 ? 'warning' : (need !== null && limit > 0 && need > limit ? 'info' : 'ok');
      storage.temp.push({ name, highWaterGb: hwS ? gb(hwS.max) : null, allocGb: gb(cur.alloc), limitGb: gb(limit), usedNowGb: gb(cur.used), p95UsedGb: us ? gb(us.p95) : null, peakUsedGb: us ? gb(us.max) : null, peakPctOfLimit: rnd(peakPct, 1), growthPerDayGb: tr.ok ? rnd(tr.plan, 3) : null, trend: trendOut(tr), recommendedGb: need === null ? null : gb(need), severity: sev });
      if (sev !== 'ok') rec(sev, 'Storage', 'TEMP ' + name + ' peaked at ' + rnd(peakPct, 0) + '% of ' + fmtGb(limit), 'Peak usage ' + (us ? fmtGb(us.max) : '-') + ' in the period (Usual High ' + (us ? fmtGb(us.p95) : '-') + '). A full TEMP stops sorts / hash joins / index builds (ORA-01652).', need !== null && need > limit ? 'Add TEMP space: about ' + fmtGb(need) + ' recommended (peak + headroom' + (tr.ok ? ' + growth' : '') + ').' : 'Find the heavy TEMP users (V$TEMPSEG_USAGE / ASH) before adding space.');
    }
    // ---- physical size, datafile ceiling ----
    const phys = cap.map(s => ({ ts: s.ts, v: num(s.data.sizes && s.data.sizes.physical_gb) })).filter(p => p.v !== null);
    if (phys.length) { const t = trend(phys, 'max'), cur = phys[phys.length - 1].v; storage.physical = { nowGb: gb(cur), datafileGb: gb(last.sizes.datafile_gb), tempfileGb: gb(last.sizes.tempfile_gb), redoGb: gb(last.sizes.redo_gb), controlfileGb: gb(last.sizes.controlfile_gb), trend: trendOut(t), growthPerDayGb: t.ok ? rnd(t.plan, 3) : null, projectedHorizonGb: t.ok ? gb(cur + t.plan * H) : null, recommendedGb: t.ok ? gb((cur + t.plan * H) * mult) : gb(cur * mult), points: ds(phys.map(p => [p.ts, rnd(p.v, 2)]), 160) }; }
    // ---- growth per month from the datafiles that were ADDED (v$datafile.creation_time), and the logical / physical size of the database ----
    {
      const dm = (Array.isArray(last && last.datafile_months) ? last.datafile_months : []).filter(m => m && /^\d{4}-\d{2}$/.test(String(m.mon)) && num(m.gb) !== null).sort((a, b) => String(a.mon).localeCompare(String(b.mon)));
      const nowD = new Date(now), curKey = nowD.getUTCFullYear() + '-' + String(nowD.getUTCMonth() + 1).padStart(2, '0');
      let monthly = null;
      if (dm.length) {
        const byKey = new Map(dm.map(m => [m.mon, m])), rowsM = []; let cum = 0;
        let y = +dm[0].mon.slice(0, 4), mo = +dm[0].mon.slice(5, 7);
        for (let n = 0; n < 30; n++) {
          const key = y + '-' + String(mo).padStart(2, '0'), m = byKey.get(key);
          cum += m ? num(m.gb) : 0;
          rowsM.push({ month: key, name: m && m.name ? m.name : (y + ' ' + new Date(Date.UTC(y, mo - 1, 1)).toLocaleString('en-US', { month: 'long', timeZone: 'UTC' })), gb: m ? rnd(num(m.gb), 2) : 0, files: m ? m.files : 0, cumGb: rnd(cum, 2) });
          if (key >= curKey) break;
          mo++; if (mo > 12) { mo = 1; y++; }
        }
        const total = rowsM.reduce((a, x) => a + x.gb, 0), afterFirst = rowsM.slice(1), sumAfter = afterFirst.reduce((a, x) => a + x.gb, 0);
        monthly = { rows: rowsM, totalGb: rnd(total, 2), months: rowsM.length, firstMonth: rowsM[0].month, firstMonthGb: rowsM[0].gb,
          avgPerMonthGb: rnd(total / rowsM.length, 2),
          avgAfterFirstPerMonthGb: afterFirst.length ? rnd(sumAfter / afterFirst.length, 2) : null,     // the first month is normally the creation of the database itself - not growth
          note: 'Only datafiles that were ADDED are counted (v$datafile.creation_time). Growth of existing autoextend datafiles is not in it - see the AWR / used-space growth for that.' };
      }
      const ph = storage.physical, ud = storage.data && storage.data.usedGb;
      storage.monthly = monthly;
      storage.sizeSummary = { logicalGb: ud === undefined ? null : ud, datafileGb: ph ? ph.datafileGb : null, tempfileGb: ph ? ph.tempfileGb : null, redoGb: ph ? ph.redoGb : null, controlfileGb: ph ? ph.controlfileGb : null, physicalGb: ph ? ph.nowGb : null,
        note: 'Logical = space really used by data in the permanent tablespaces. Physical = datafiles + tempfiles + redo logs + control files on disk.' };
    }
    if (last && last.datafiles && num(last.datafiles.max) > 0) {
      const c = num(last.datafiles.count), m = num(last.datafiles.max), p = c / m * 100;
      storage.datafiles = { count: c, tempfiles: num(last.datafiles.tempfiles), max: m, pct: rnd(p, 1), severity: p >= 98 ? 'critical' : p >= 90 ? 'warning' : 'ok' };
      if (p >= 90) rec(storage.datafiles.severity, 'Storage', 'Datafile count is ' + rnd(p, 0) + '% of db_files (' + c + ' of ' + m + ')', 'Reaching db_files blocks every new datafile / tablespace even if disk space is free.', 'Raise db_files (needs restart) or use bigfile tablespaces / larger datafiles.');
    }
    // ---- where the database growth lands: each permanent tablespace's growth is split over the places (ASM disk group / OS directory) that hold its datafiles ----
    const locGrowth = new Map(), locFiles = new Map();
    {
      const tl = Array.isArray(last && last.ts_locations) ? last.ts_locations : [];
      const byTs = new Map();
      for (const r of tl) { const gbv = num(r.gb); if (!r.ts || !r.loc || gbv === null) continue; if (!byTs.has(r.ts)) byTs.set(r.ts, []); byTs.get(r.ts).push({ loc: String(r.loc), gb: gbv }); const k = String(r.loc); locFiles.set(k, (locFiles.get(k) || 0) + gbv); }
      for (const t of storage.tablespaces) {
        if (t.contents === 'UNDO' || t.contents === 'TEMPORARY' || !(t.growthPerDayGb > 0)) continue;
        const parts = byTs.get(t.name); if (!parts || !parts.length) continue;
        const tot = parts.reduce((a, x) => a + x.gb, 0); if (!(tot > 0)) continue;
        for (const x of parts) locGrowth.set(x.loc, (locGrowth.get(x.loc) || 0) + t.growthPerDayGb * x.gb / tot);
      }
    }
    // ---- ASM disk groups (usable free = after mirroring; growth = the larger of the database growth that lands here and the measured consumption of the group) ----
    const amap = new Map();
    for (const s of cap) for (const a of (s.data.asm || [])) { if (!a || !a.name) continue; if (!amap.has(a.name)) amap.set(a.name, []); amap.get(a.name).push({ ts: s.ts, total: num(a.total_gb), free: num(a.free_gb), usable: num(a.usable_gb), req: num(a.req_mirror_gb), offline: num(a.offline_disks) || 0, red: a.redundancy, state: a.state, ext: num(a.ext_room_gb) }); }
    for (const [name, pts] of amap) {
      const cur = pts[pts.length - 1], factor = /HIGH/i.test(cur.red || '') ? 3 : /NORM/i.test(cur.red || '') ? 2 : 1;
      const usableNow = cur.usable !== null ? cur.usable : (cur.free !== null ? cur.free / factor : null);
      const usedPts = pts.filter(p => p.total !== null && p.free !== null).map(p => ({ ts: p.ts, v: (p.total - p.free) / factor })), tr = trend(usedPts, 'last');
      const gTrend = tr.ok ? tr.plan : null, dbG = locGrowth.has('+' + String(name).toUpperCase()) ? locGrowth.get('+' + String(name).toUpperCase()) : (locGrowth.has('+' + name) ? locGrowth.get('+' + name) : null);
      const g = gTrend === null && dbG === null ? null : Math.max(gTrend === null ? 0 : gTrend, dbG === null ? 0 : dbG);
      const dfGb = locFiles.has('+' + name) ? locFiles.get('+' + name) : (locFiles.has('+' + String(name).toUpperCase()) ? locFiles.get('+' + String(name).toUpperCase()) : null);
      const daysToFull = g > 0 && usableNow !== null ? Math.max(0, usableNow / g) : null;
      const usablePct = cur.total > 0 && usableNow !== null ? usableNow / (cur.total / factor) * 100 : null, usedPct = cur.total > 0 ? (cur.total - cur.free) / cur.total * 100 : null;
      let sev = sevOf(usablePct === null ? null : 100 - usablePct, daysToFull, 80, 90);
      const notes = [];
      if (cur.offline > 0) { sev = 'critical'; notes.push(cur.offline + ' disk(s) not ONLINE - redundancy is reduced right now'); }
      if (usableNow !== null && usableNow < 0) { sev = 'critical'; notes.push('usable free space is NEGATIVE: the group cannot survive a disk failure'); }
      if (cur.state && !/^(MOUNTED|CONNECTED)$/i.test(cur.state)) notes.push('state ' + cur.state);
      const need = g === null ? null : g * H * mult;
      storage.asm.push({ datafilesGb: dfGb === null ? null : gb(dfGb), dbGrowthPerDayGb: dbG === null ? null : rnd(dbG, 3), consumptionPerDayGb: gTrend === null ? null : rnd(gTrend, 3), growthSource: dbG !== null && (gTrend === null || dbG >= gTrend) ? 'database growth' : 'disk group consumption', usedGb: cur.total !== null && cur.free !== null ? gb(cur.total - cur.free) : null, usableTotalGb: cur.total !== null ? gb(cur.total / factor) : null, usableUsedGb: cur.total !== null && usableNow !== null ? gb(cur.total / factor - usableNow) : null, autoextRoomGb: cur.ext === null || cur.ext === undefined ? null : gb(cur.ext), name, redundancy: cur.red || null, totalGb: gb(cur.total), freeGb: gb(cur.free), usableGb: gb(usableNow), usedPct: rnd(usedPct, 1), usableFreePct: rnd(usablePct, 1), reqMirrorGb: gb(cur.req), offlineDisks: cur.offline,
        growthPerDayGb: g === null ? null : rnd(g, 3), trend: trendOut(tr), daysToFull: daysToFull === null ? null : rnd(daysToFull, 0), needGbForHorizon: need === null ? null : gb(need), severity: sev, notes, points: ds(pts.filter(p => p.usable !== null).map(p => [p.ts, rnd(p.usable, 1)]), 90) });
      if (sev !== 'ok') rec(sev, 'Storage', 'ASM disk group ' + name + ' - usable free ' + (usableNow === null ? '-' : fmtGb(usableNow)) + (daysToFull !== null ? ', full in ~' + fmtDays(daysToFull) : ''), 'Consumption ' + (g ? fmtGb(g) + '/day' : 'no trend yet') + ' | ' + (notes.join('; ') || 'usable free space is low'), need !== null && usableNow !== null && need > usableNow ? 'Add disks: at least +' + fmtGb(need - usableNow) + ' usable (' + H + ' days of growth + headroom; raw disk needed is x' + factor + ' for ' + (cur.red || 'this') + ' redundancy).' : 'Free up space or add disks before the group fills.');
    }
    for (const a of storage.asm) if (a.autoextRoomGb !== null && a.usableGb !== null && a.autoextRoomGb > a.usableGb && a.autoextRoomGb > 0) rec('info', 'Storage', 'Autoextend is over-committed on ASM disk group ' + a.name, 'Datafiles in ' + a.name + ' may still autoextend by up to ' + fmtGb(a.autoextRoomGb) + ' (MAXSIZE), but only ' + fmtGb(a.usableGb) + ' is really usable.', 'MAXSIZE is not a guarantee: the disk group runs out first. Judge the real runway by the ASM row, and add disks before tablespaces reach their MAXSIZE.', 'asmext', [a.name]);
    storage.osLocations = [...locFiles.keys()].filter(k => !k.startsWith('+')).map(k => ({ path: k, datafilesGb: gb(locFiles.get(k)), growthPerDayGb: locGrowth.has(k) ? rnd(locGrowth.get(k), 3) : null })).sort((a, b) => b.datafilesGb - a.datafilesGb);
    storage.asm.sort((a, b) => (sevRank[b.severity] - sevRank[a.severity]) || ((a.daysToFull === null ? 1e9 : a.daysToFull) - (b.daysToFull === null ? 1e9 : b.daysToFull)));
    // ---- FRA + archive + backup volume ----
    const fpts = cap.map(s => ({ ts: s.ts, f: (s.data.fra || [])[0] })).filter(p => p.f && num(p.f.limit_gb) > 0);
    const arch = cap.map(s => ({ ts: s.ts, v: num(s.data.archive && s.data.archive.gb24) })).filter(p => p.v !== null);
    const archS = stats(arch.map(p => p.v)), archTr = trend(arch, 'max');
    if (arch.length) {
      const threads = new Map();
      for (const s of cap) for (const t of ((s.data.archive || {}).threads || [])) { if (!threads.has(t.thread)) threads.set(t.thread, []); threads.get(t.thread).push(num(t.gb)); }
      storage.archive = { gbPerDayAvg: gb(archS.avg), gbPerDayP95: gb(archS.p95), gbPerDayMax: gb(archS.max), logsPerDayNow: num(last.archive && last.archive.n24), trend: trendOut(archTr), perThread: [...threads.entries()].map(([th, a]) => ({ thread: th, gbPerDayAvg: gb(stats(a).avg), gbPerDayMax: gb(stats(a).max) })), points: ds(arch.map(p => [p.ts, rnd(p.v, 2)]), 120), logMode: last.log_mode || null, destinations: Array.isArray(last.archive_dest) ? last.archive_dest : [] };
    }
    const bk = cap.map(s => ({ ts: s.ts, v: num(s.data.backup && s.data.backup.gb24) })).filter(p => p.v !== null), bkS = stats(bk.map(p => p.v));
    if (bkS) storage.backup = { gbPerDayAvg: gb(bkS.avg), gbPerDayMax: gb(bkS.max), note: 'output size of RMAN jobs that started in the last 24 h (rolling)' };
    if (fpts.length) {
      const cur = fpts[fpts.length - 1].f, lim = num(cur.limit_gb), usedNow = num(cur.used_gb), recl = num(cur.reclaimable_gb) || 0, eff = usedNow - recl;
      const effPts = fpts.map(p => ({ ts: p.ts, v: num(p.f.used_gb) - (num(p.f.reclaimable_gb) || 0) })), tr = trend(effPts, 'max'), g = tr.ok ? tr.plan : null;
      const pctNow = lim > 0 ? eff / lim * 100 : null, daysToFull = g > 0 ? Math.max(0, (lim - eff) / g) : null;
      const archRate = archS ? archS.p95 : null, holdDays = archRate > 0 ? lim / archRate : null;
      // required FRA = (archive per day Usual High) x (days of archivelogs kept = at least the backup interval, assume 2) + 1 full backup set if backups also live in the FRA ; shown as a guide, the user's retention policy decides
      const needFra = archRate === null ? null : Math.max(eff * mult, archRate * 2 * mult + (bkS ? bkS.max : 0));
      const sev = sevOf(pctNow, daysToFull, 80, 90);
      storage.fra = { name: cur.name || null, limitGb: gb(lim), usedGb: gb(usedNow), reclaimableGb: gb(recl), effectiveUsedGb: gb(eff), pctEffective: rnd(pctNow, 1), growthPerDayGb: g === null ? null : rnd(g, 3), trend: trendOut(tr), daysToFull: daysToFull === null ? null : rnd(daysToFull, 0),
        archiveHoldDaysAtP95: holdDays === null ? null : rnd(holdDays, 1), recommendedGb: needFra === null ? null : gb(needFra), severity: sev, points: ds(effPts.map(p => [p.ts, rnd(p.v, 2)]), 90) };
      if (sev !== 'ok') rec(sev, 'Storage', 'FRA ' + (cur.name || '') + ' is ' + rnd(pctNow, 0) + '% full' + (daysToFull !== null ? ', full in ~' + fmtDays(daysToFull) : ''), 'Used ' + fmtGb(usedNow) + ' (reclaimable ' + fmtGb(recl) + ') of ' + fmtGb(lim) + (archS ? ' | archive log volume Usual High ' + fmtGb(archS.p95) + '/day' : ''), needFra !== null && needFra > lim ? 'Raise db_recovery_file_dest_size to about ' + fmtGb(needFra) + ' (or shorten the RMAN retention / back up archivelogs more often).' : 'Run an RMAN archivelog backup + DELETE OBSOLETE, or enlarge the FRA.');
    } else if (arch.length && last && last.archive) {
      // no FRA (archive destination is a plain filesystem / ASM group): show what the destination must hold
      storage.fra = null;
    }
    // ---- FRA: what is filling it (by file type) ----
    const fu = Array.isArray(last && last.fra_usage) ? last.fra_usage.map(u => ({ type: u.type, usedPct: num(u.used_pct), reclaimablePct: num(u.reclaimable_pct), files: num(u.files) })).filter(u => u.usedPct !== null).sort((a, b) => b.usedPct - a.usedPct) : [];
    if (storage.fra && fu.length) {
      storage.fra.usage = fu;
      const al = fu.find(u => /ARCHIVED/i.test(u.type)), fl = fu.find(u => /FLASHBACK/i.test(u.type)), bp = fu.find(u => /BACKUP PIECE/i.test(u.type));
      if (al && al.usedPct >= 40 && (al.reclaimablePct || 0) < 10) rec('warning', 'Storage', 'Archive logs fill ' + rnd(al.usedPct, 0) + '% of the FRA and almost none can be deleted', 'Only ' + rnd(al.reclaimablePct || 0, 0) + '% of them are reclaimable, so Oracle cannot free the space on its own.', 'Check that archive logs are backed up (RMAN) and applied on every standby, and that the deletion policy / retention matches. Otherwise the FRA fills up and the database stops archiving.', 'frause');
      if (fl && fl.usedPct >= 30) rec('info', 'Storage', 'Flashback logs use ' + rnd(fl.usedPct, 0) + '% of the FRA', 'Flashback logging grows with the change rate.', 'Keep db_flashback_retention_target realistic and include flashback logs when you size the FRA.', 'frafb');
      if (bp && bp.usedPct >= 50) rec('info', 'Storage', 'Backup pieces use ' + rnd(bp.usedPct, 0) + '% of the FRA', 'Backups kept in the FRA compete with archive logs for the same space.', 'Move backups to another destination or shorten the retention.', 'frabk');
    }
    // ---- redo log switch rate (log size vs peak redo) ----
    {
      const per = cap.map(s => { const r = s.data.redo; if (!r || !Array.isArray(r.switches_by_hour) || !r.switches_by_hour.length) return null; return { ts: s.ts, peak: Math.max.apply(null, r.switches_by_hour.map(x => num(x.peak_per_hour) || 0)), avg: r.switches_by_hour.reduce((a, x) => a + (num(x.avg_per_hour) || 0), 0) / r.switches_by_hour.length }; }).filter(Boolean);
      const lr = last && last.redo, sizes = lr && Array.isArray(lr.threads) ? lr.threads.map(t => num(t.size_mb)).filter(v => v !== null && v > 0) : [];
      if (per.length && sizes.length) {
        const pk = stats(per.map(x => x.peak)), av = stats(per.map(x => x.avg)), size = Math.min.apply(null, sizes), peak = pk.max, p95 = pk.p95;
        const target = Math.min(16384, Math.ceil(size * Math.max(p95, 1) / 4 / 256) * 256), sev = p95 >= 30 ? 'warning' : p95 >= 12 ? 'info' : 'ok';
        storage.redoLogs = { sizeMb: rnd(size, 0), groupsPerThread: lr.threads.map(t => num(t.groups)).filter(v => v !== null).reduce((a, b) => Math.min(a, b), 99), members: lr.threads.reduce((a, t) => Math.max(a, num(t.members) || 0), 0), switchesPerHourAvg: rnd(av.avg, 1), switchesPerHourP95: rnd(p95, 0), switchesPerHourPeak: rnd(peak, 0), recommendedSizeMb: sev === 'ok' ? null : target, severity: sev };
        if (sev !== 'ok') rec(sev, 'Storage', 'Redo logs switch too often at the peak: ' + rnd(p95, 0) + ' per hour (Usual High), max ' + rnd(peak, 0), 'Redo log size is ' + rnd(size, 0) + ' MB. More than ~12 switches per hour means the logs are too small for the redo rate.', 'Add larger redo log groups (about ' + target + ' MB for roughly 4 switches per hour at the peak) and drop the small ones. Frequent switches add checkpoints, "log file switch" waits and archive load.', 'redo');
      }
    }
    // ---- backup health ----
    {
      const bh = cap.map(s => { const b = s.data.backup; return b ? { ts: s.ts, failed: num(b.failed24), elapsed: num(b.elapsed_max_min), ok: num(b.last_ok_hours), never: !!b.never_ok } : null; }).filter(Boolean);
      if (bh.length && storage.backup) {
        const lb = bh[bh.length - 1], el = bh.filter(x => x.elapsed !== null && x.elapsed > 0), es = el.length ? stats(el.map(x => x.elapsed)) : null, et = el.length ? trend(el.map(x => ({ ts: x.ts, v: x.elapsed })), 'max') : null;
        storage.backup.failed24 = lb.failed; storage.backup.lastOkHoursAgo = lb.ok;
        storage.backup.elapsedMaxMin = es ? rnd(es.max, 0) : null; storage.backup.elapsedP95Min = es ? rnd(es.p95, 0) : null; storage.backup.elapsedTrend = et ? trendOut(et) : null;
        storage.backup.elapsedProjectedMin = es && et && et.ok ? rnd(es.p95 + et.plan * H, 0) : null;
        storage.backup.neverOk = lb.never;
        storage.backup.severity = (lb.never || (lb.ok !== null && lb.ok > 168)) ? 'critical' : (lb.failed > 0 || (lb.ok !== null && lb.ok > 72)) ? 'warning' : 'ok';
        if (lb.never) rec('critical', 'Storage', 'No successful DB FULL / INCR backup found', 'V$RMAN_BACKUP_JOB_DETAILS has no completed database backup.', 'Verify the backup setup now and run a full / level 0 backup.', 'bkold');
        if (lb.failed > 0) rec('warning', 'Storage', lb.failed + ' RMAN job(s) failed in the last 24 h', 'Failed backups mean the FRA keeps archive logs that can never be deleted, and recovery points are missing.', 'Check V$RMAN_BACKUP_JOB_DETAILS / the RMAN log and fix the failure.', 'bkfail');
        if (lb.ok !== null && lb.ok > 72) rec(lb.ok > 168 ? 'critical' : 'warning', 'Storage', 'No successful full / incremental backup for ' + rnd(lb.ok / 24, 1) + ' days', 'Last good DB FULL / INCR backup was ' + rnd(lb.ok, 0) + ' h ago.', 'Check the backup schedule; archive logs cannot be deleted until they are backed up.', 'bkold');
        if (es && et && et.ok && et.days >= 7 && storage.backup.elapsedProjectedMin > es.p95 * 1.5 && storage.backup.elapsedProjectedMin > 30) rec('info', 'Storage', 'Backup window is growing: ' + rnd(es.p95, 0) + ' min now -> ~' + storage.backup.elapsedProjectedMin + ' min in ' + H + ' days', 'Backup time grows with the data size.', 'Check that the backup still fits the maintenance window; consider incremental backups, parallelism or block change tracking.', 'bkwin');
      }
    }
    if (storage.archive && archS && archS.max > 0 && archTr.ok && archTr.plan > 0 && archTr.days >= 7 && archTr.plan * 30 > archS.avg * 0.25) rec('info', 'Storage', 'Archive log volume is rising: +' + fmtGb(archTr.plan * 30) + '/day per month', 'Average ' + fmtGb(archS.avg) + '/day, now trending to ' + fmtGb(archS.avg + archTr.plan * H) + '/day in ' + H + ' days.', 'Size FRA / archive destination and the standby apply capacity for the higher redo rate.');
    if (last && last.limited) { storage.limited = true; warnings.push('Database is not fully open (standby in MOUNT state): DBA_* views are not available, so used space / MAXSIZE of tablespaces could not be read. Run history on an open / read-only (Active Data Guard) standby for full detail.'); }
    if (!storage.tablespaces.length) warnings.push('No tablespace history in this period.');
  } catch (e) { warnings.push('storage analysis failed: ' + (e && e.message)); }

  // ═════════════════════════ MEMORY / SESSIONS / CPU (per instance) ═════════════════════════
  const memory = { instances: [], cluster: null, n1: null, limited: false };
  try {
    const inst = new Map();    // inst_id -> array of {ts, ...}
    for (const s of cap) for (const i of (s.data.instances || [])) { if (!i || i.inst_id === undefined) continue; if (!inst.has(i.inst_id)) inst.set(i.inst_id, []); inst.get(i.inst_id).push(Object.assign({ ts: s.ts }, i)); }
    const col = (arr, k) => arr.map(x => ({ ts: x.ts, v: num(x[k]) }));
    const vals = (arr, k) => arr.map(x => num(x[k])).filter(v => v !== null);
    for (const [id, arr] of [...inst.entries()].sort((a, b) => a[0] - b[0])) {
      const cur = arr[arr.length - 1], notes = [];
      const sga = stats(vals(arr, 'sga_gb')), pgaS = stats(vals(arr, 'pga_alloc_gb')), pgaMax = stats(vals(arr, 'pga_max_gb')), sess = stats(vals(arr, 'sessions')), proc = stats(vals(arr, 'processes')), cpuS = stats(vals(arr, 'cpu_pct')), cpuMaxS = stats(vals(arr, 'cpu_max_pct')), bh = stats(vals(arr, 'buffer_hit_pct'));
      const sgaMaxCfg = num(cur.sga_max_gb), sgaTarget = num(cur.sga_target_gb), pgaTarget = num(cur.pga_target_gb), pgaLimit = num(cur.pga_limit_gb), memTarget = num(cur.memory_target_gb), hostMem = num(cur.host_mem_gb), cores = num(cur.cpu_count), sessLimit = num(cur.sessions_limit), procLimit = num(cur.processes_limit);
      const lowOff = t => (t && t.ok && t.conf === 'low') ? { ok: false, days: t.days, reason: 'less than 7 days of history - not extrapolated' } : t;     // a 90-day extrapolation of a few days is noise
      const sessTr = lowOff(trend(col(arr, 'sessions'), 'max')), procTr = lowOff(trend(col(arr, 'processes'), 'max')), cpuTr = lowOff(trend(col(arr, 'cpu_pct'), 'max')), pgaTr = lowOff(trend(col(arr, 'pga_alloc_gb'), 'max'));
      const peakPga = Math.max(pgaS ? pgaS.max : 0, pgaMax ? pgaMax.max : 0);
      const sessPeak = sess ? sess.max : null, sessProj = sessPeak === null ? null : (sessTr.ok ? sessPeak + sessTr.plan * H : sessPeak);
      const grow = sessPeak > 0 && sessProj > sessPeak ? sessProj / sessPeak : 1;
      const pgaProj = Math.max(peakPga * grow, pgaTr.ok ? (pgaS.max + pgaTr.plan * H) : 0);
      const pgaNeed = peakPga > 0 ? pgaProj * mult : null;
      // ---- PGA ----
      const pgaLimUse = pgaLimit > 0 ? pgaLimit : null, pgaPct = pgaLimUse && peakPga ? peakPga / pgaLimUse * 100 : null, pgaProjPct = pgaLimUse && pgaProj ? pgaProj / pgaLimUse * 100 : null;
      let pgaSev = pgaPct === null ? 'ok' : pgaPct >= 90 || (pgaProjPct !== null && pgaProjPct >= 100) ? 'critical' : pgaPct >= 75 || (pgaProjPct !== null && pgaProjPct >= 85) ? 'warning' : 'ok';
      // ---- sessions / processes ----
      const sessPct = sessLimit > 0 && sessPeak !== null ? sessPeak / sessLimit * 100 : null, sessProjPct = sessLimit > 0 && sessProj !== null ? sessProj / sessLimit * 100 : null;
      const procPeak = proc ? proc.max : null, procProj = procPeak === null ? null : (procTr.ok ? procPeak + procTr.plan * H : procPeak), procPct = procLimit > 0 && procPeak !== null ? procPeak / procLimit * 100 : null, procProjPct = procLimit > 0 && procProj !== null ? procProj / procLimit * 100 : null;
      const lim = (p, pp) => p === null ? 'ok' : p >= 90 || (pp !== null && pp >= 100) ? 'critical' : p >= 75 || (pp !== null && pp >= 85) ? 'warning' : 'ok';
      const sessSev = lim(sessPct, sessProjPct), procSev = lim(procPct, procProjPct);
      // ---- host memory fit (Oracle memory = SGA max + PGA peak; free memory is NOT used: Linux page cache makes it misleading) ----
      const sgaPlan = sgaMaxCfg || memTarget || (sga ? sga.max : 0), oraMem = sgaPlan + (pgaNeed === null ? peakPga : pgaProj), oraPct = hostMem > 0 ? oraMem / hostMem * 100 : null;
      const hostSev = oraPct === null ? 'ok' : oraPct >= 90 ? 'critical' : oraPct >= 80 ? 'warning' : 'ok';
      // ---- CPU ----
      const cpuP95 = cpuS ? cpuS.p95 : null, cpuProj = cpuP95 === null ? null : Math.min(100, cpuP95 + (cpuTr.ok ? cpuTr.plan * H : 0))   /* Host CPU Utilization (%) can never exceed 100 */, cpuSev = cpuP95 === null ? 'ok' : (cpuProj >= 85 || cpuP95 >= 85) ? 'critical' : (cpuProj >= 70 || cpuP95 >= 70) ? 'warning' : 'ok';
      const coresNeed = cores > 0 && cpuProj !== null ? Math.ceil(cores * cpuProj / 70) : null;
      // ---- SGA / buffer cache advice (evidence based only) ----
      let sgaAdvice = null;
      if (bh && bh.p50 !== null && bh.p50 < 90 && hostMem > 0 && oraPct !== null && oraPct < 70) sgaAdvice = 'Buffer cache hit ratio median ' + rnd(bh.p50, 1) + '% and the host has spare memory (Oracle uses ' + rnd(oraPct, 0) + '% of ' + fmtGb(hostMem) + '): check V$DB_CACHE_ADVICE - a larger SGA can help.';
      const nm = cur.name || String(id), grow2 = (p, pp) => (pp !== null && p !== null && pp > p + 1 ? ', ~' + rnd(pp, 0) + '% in ' + H + ' days' : '');
      if (pgaSev !== 'ok') rec(pgaSev, 'Memory', 'PGA is close to pga_aggregate_limit', 'peak ' + fmtGb(peakPga) + ' = ' + rnd(pgaPct, 0) + '% of the limit ' + fmtGb(pgaLimUse) + grow2(pgaPct, pgaProjPct) + (sess ? ' (Usual High ' + fmtGb(pgaS ? pgaS.p95 : null) + ' with ' + Math.round(sess.p95) + ' sessions)' : ''), 'Raise pga_aggregate_limit / target to about ' + fmtGb(pgaNeed) + ' (peak x growth x headroom) after checking the host has the memory. At the limit Oracle ends sessions (ORA-04036).', 'pga', nm);
      if (sessSev !== 'ok') rec(sessSev, 'Memory', 'Sessions are close to the SESSIONS limit', 'peak ' + Math.round(sessPeak) + ' of ' + sessLimit + ' (' + rnd(sessPct, 0) + '%)' + (sessProjPct !== null && sessProjPct > sessPct + 1 ? ', ~' + Math.round(sessProj) + ' in ' + H + ' days' : ''), 'Raise SESSIONS / PROCESSES to about ' + Math.ceil(sessProj * mult / 50) * 50 + ' (restart needed) and re-check PGA / host memory for that many sessions. At the limit new logins fail (ORA-00018).', 'sess', nm);
      if (procSev !== 'ok') rec(procSev, 'Memory', 'Processes are close to the PROCESSES limit', 'peak ' + Math.round(procPeak) + ' of ' + procLimit + ' (' + rnd(procPct, 0) + '%)' + (procProjPct !== null && procProjPct > procPct + 1 ? ', ~' + Math.round(procProj) + ' in ' + H + ' days' : ''), 'Raise PROCESSES to about ' + Math.ceil(procProj * mult / 50) * 50 + ' (restart needed). At the limit new connections fail (ORA-00020).', 'proc', nm);
      if (hostSev !== 'ok') rec(hostSev, 'Memory', 'Oracle memory is too large for the host RAM', 'SGA ' + fmtGb(sgaPlan) + ' + PGA ' + fmtGb(pgaProj) + ' = ' + rnd(oraPct, 0) + '% of ' + fmtGb(hostMem) + ' RAM', 'Add RAM, or lower SGA / PGA; use HugePages for the SGA. Too little room for the OS and page cache causes swapping.', 'host', nm);
      if (cpuSev !== 'ok') rec(cpuSev, 'CPU', 'CPU is running hot', 'Usual High ' + rnd(cpuP95, 0) + '%, peak ' + rnd(Math.max(cpuS.max, cpuMaxS ? cpuMaxS.max : 0), 0) + '% on ' + (cores || '?') + ' CPU(s)' + (cpuTr.ok && cpuTr.plan > 0 ? ', trending to ~' + rnd(cpuProj, 0) + '% in ' + H + ' days' : ''), coresNeed && coresNeed > cores ? 'Plan about ' + coresNeed + ' CPUs (keeps Usual High at or under 70%), or tune the top CPU SQL.' : 'Tune the top CPU SQL / spread the load.', 'cpu', nm);
      if (sgaAdvice) rec('info', 'Memory', 'SGA may be too small', sgaAdvice, 'Check V$DB_CACHE_ADVICE before changing anything.', 'sga', nm);
      if (!sess) notes.push('no session data'); if (memTarget > 0) notes.push('AMM (memory_target ' + fmtGb(memTarget) + ')');
      memory.instances.push({ instId: id, name: cur.name || String(id), host: cur.host || null, status: cur.status || null, snapshots: arr.length, cores,
        sga: { nowGb: sga ? gb(sga.now) : null, maxGb: gb(sgaMaxCfg), targetGb: gb(sgaTarget), memoryTargetGb: gb(memTarget), peakGb: sga ? gb(sga.max) : null, advice: sgaAdvice },
        pga: { nowGb: pgaS ? gb(pgaS.now) : null, p95Gb: pgaS ? gb(pgaS.p95) : null, peakGb: gb(peakPga), targetGb: gb(pgaTarget), limitGb: gb(pgaLimUse), peakPctOfLimit: rnd(pgaPct, 1), projectedGb: peakPga ? gb(pgaProj) : null, recommendedGb: pgaNeed === null ? null : gb(pgaNeed), trend: trendOut(pgaTr), severity: pgaSev },
        sessions: { nowCount: sess ? sess.now : null, p95: sess ? Math.round(sess.p95) : null, peak: sessPeak === null ? null : Math.round(sessPeak), peakSinceStartup: num(cur.sessions_peak_since_startup), limit: sessLimit, pctOfLimit: rnd(sessPct, 1), projected: sessProj === null ? null : Math.round(sessProj), recommendedLimit: sessProj === null ? null : Math.ceil(sessProj * mult / 50) * 50, trend: trendOut(sessTr), severity: sessSev },
        processes: { nowCount: proc ? proc.now : null, peak: procPeak === null ? null : Math.round(procPeak), limit: procLimit, pctOfLimit: rnd(procPct, 1), projected: procProj === null ? null : Math.round(procProj), recommendedLimit: procProj === null ? null : Math.ceil(procProj * mult / 50) * 50, trend: trendOut(procTr), severity: procSev },
        host: { memGb: gb(hostMem), oracleMemGb: gb(oraMem), oraclePctOfHost: rnd(oraPct, 1), freeMemNowGb: gb(num(cur.host_free_gb)), severity: hostSev },
        cpu: { p95Pct: cpuS ? rnd(cpuP95, 1) : null, peakPct: cpuS ? rnd(Math.max(cpuS.max, cpuMaxS ? cpuMaxS.max : 0), 1) : null, avgPct: cpuS ? rnd(cpuS.avg, 1) : null, projectedP95Pct: cpuProj === null ? null : rnd(cpuProj, 1), trend: trendOut(cpuTr), cores, coresRecommended: coresNeed, loadNow: num(cur.load_1m), severity: cpuSev },
        bufferHit: bh ? { medianPct: rnd(bh.p50, 1), minPct: rnd(bh.min, 1) } : null, severity: [pgaSev, sessSev, procSev, hostSev, cpuSev].reduce(worst, 'ok'), notes,
        series: { processes: dsMax(col(arr, 'processes').filter(p => p.v !== null).map(p => [p.ts, p.v]), 120), cpuMax: dsMax(col(arr, 'cpu_max_pct').filter(p => p.v !== null).map(p => [p.ts, rnd(p.v, 1)]), 120), pga: ds(col(arr, 'pga_alloc_gb').filter(p => p.v !== null).map(p => [p.ts, rnd(p.v, 2)]), 120), sessions: ds(col(arr, 'sessions').filter(p => p.v !== null).map(p => [p.ts, p.v]), 120), cpu: ds(col(arr, 'cpu_pct').filter(p => p.v !== null).map(p => [p.ts, rnd(p.v, 1)]), 120), sga: ds(col(arr, 'sga_gb').filter(p => p.v !== null).map(p => [p.ts, rnd(p.v, 2)]), 120) } });
    }
    // ---- cluster totals + N+1 (RAC) ----
    if (memory.instances.length > 1) {
      const n = memory.instances.length, perTs = cap.map(s => { const is = s.data.instances || []; return { ts: s.ts, n: is.length, sess: is.reduce((a, i) => a + (num(i.sessions) || 0), 0), pga: is.reduce((a, i) => a + (num(i.pga_alloc_gb) || 0), 0), busy: is.reduce((a, i) => a + (num(i.cpu_count) || 0) * (num(i.cpu_pct) || 0) / 100, 0) }; }).filter(p => p.n === n);
      const sPeak = stats(perTs.map(p => p.sess)), pPeak = stats(perTs.map(p => p.pga)), bPeak = stats(perTs.map(p => p.busy));
      const ins = memory.instances, minSessLimit = Math.min.apply(null, ins.map(i => i.sessions.limit || Infinity)), minPgaLimit = Math.min.apply(null, ins.map(i => i.pga.limitGb || Infinity));
      const totalCores = ins.reduce((a, i) => a + (i.cores || 0), 0), biggest = Math.max.apply(null, ins.map(i => i.cores || 0)), survCores = totalCores - biggest;
      const maxPeakPga = Math.max.apply(null, ins.map(i => i.pga.peakGb || 0));
      const survSess = sPeak ? sPeak.max / (n - 1) : null, survPga = pPeak ? pPeak.max / (n - 1) : null, survCpuPct = bPeak && survCores > 0 ? bPeak.max / survCores * 100 : null;
      const minHost = Math.min.apply(null, ins.map(i => i.host.memGb || Infinity)), maxSga = Math.max.apply(null, ins.map(i => i.sga.maxGb || i.sga.memoryTargetGb || 0));
      const checks = [];
      const chk = (what, value, limit, unit) => { const p = limit && limit !== Infinity && value !== null ? value / limit * 100 : null; const sev = p === null ? 'ok' : p >= 100 ? 'critical' : p >= 85 ? 'warning' : 'ok'; checks.push({ what, value: value === null ? null : rnd(value, 1), limit: limit === Infinity ? null : rnd(limit, 1), unit, pct: rnd(p, 0), severity: sev }); };
      if (survSess !== null) chk('sessions', survSess, minSessLimit, 'sessions');
      if (survPga !== null) chk('PGA', survPga, minPgaLimit, 'GB');
      if (survCpuPct !== null) chk('CPU load', survCpuPct, 100, '%');
      if (survPga !== null && minHost !== Infinity) chk('Oracle memory (SGA + PGA) vs host RAM', maxSga + survPga, minHost * 0.9, 'GB');
      { const bad = checks.filter(c => c.severity !== 'ok'); if (bad.length) rec(bad.reduce((w, c) => worst(w, c.severity), 'ok'), 'RAC', 'If one node fails, the ' + (n - 1) + ' remaining node(s) cannot carry the cluster peak', bad.map(c => c.what + ': ' + c.value + ' ' + c.unit + ' per surviving instance = ' + c.pct + '% of ' + c.limit + ' ' + c.unit).join('; ') + ' (cluster peak ' + (sPeak ? Math.round(sPeak.max) + ' sessions' : '') + ')', 'Size each node so that N-1 nodes can carry the peak (more CPU / RAM / SESSIONS), or limit the connections with services.'); }
      memory.cluster = { instances: n, sessionsPeak: sPeak ? Math.round(sPeak.max) : null, sessionsP95: sPeak ? Math.round(sPeak.p95) : null, pgaPeakGb: pPeak ? gb(pPeak.max) : null, cpuBusyCoresPeak: bPeak ? rnd(bPeak.max, 1) : null, totalCores, series: { sessions: ds(perTs.map(p => [p.ts, p.sess]), 120), pga: ds(perTs.map(p => [p.ts, rnd(p.pga, 2)]), 120) } };
      memory.n1 = { survivors: n - 1, survivingCores: survCores, checks };
      const loads = ins.map(i => i.sessions.peak || 0), tot = loads.reduce((a, b) => a + b, 0);
      if (tot > 100 && Math.max.apply(null, loads) / tot > 0.7) rec('info', 'RAC', 'Load is not balanced: one instance carries ' + rnd(Math.max.apply(null, loads) / tot * 100, 0) + '% of the sessions', 'Instances: ' + ins.map(i => i.name + ' ' + (i.sessions.peak || 0)).join(', '), 'Check service definitions / SCAN connect strings so work is spread (or intentionally pinned).');
    }
    if (!memory.instances.length) { memory.limited = true; if (cap.length) warnings.push('No per-instance memory data in the snapshots.'); }
  } catch (e) { warnings.push('memory analysis failed: ' + (e && e.message)); }

  // ═════════════════════════ DR / DATA GUARD ═════════════════════════
  const dr = { role: meta.role, configured: false, lag: null, gaps: null, standbyRequirement: null, peers: [], notes: [] };
  // standby destinations of one saved Data Guard response (status view + config view merged by destination number)
  const standbyDestsOf = d => {
    const m = new Map(), id = x => String(x['DEST#'] !== undefined ? x['DEST#'] : x.DEST_ID);
    const get = x => { let e = m.get(id(x)); if (!e) { e = { id: id(x), name: null, status: null, error: null, gapStatus: null, archived: null, applied: null }; m.set(id(x), e); } return e; };
    const isSb = new Set((d.destsConfig || []).concat(d.standbyDests || []).filter(x => !x.TARGET || /STANDBY/i.test(x.TARGET)).filter(x => !(d.destsConfig || []).some(k => id(k) === id(x) && !/STANDBY/i.test(k.TARGET || ''))).map(id));
    for (const x of (d.standbyDests || [])) if (!/INACTIVE/i.test(x.STATUS || '')) { const e = get(x); e.name = x.DB_UNIQUE_NAME; e.status = x.STATUS; e.error = x.ERROR; }
    for (const x of (d.dests || [])) { if (!(isSb.has(id(x)) || /PHYSICAL|LOGICAL|SNAPSHOT/i.test(x.TYPE || ''))) continue; const e = get(x); e.name = x.DB_UNIQUE_NAME || e.name; e.status = x.STATUS || e.status; e.error = x.ERROR || e.error; e.gapStatus = x.GAP_STATUS; e.archived = num(x.ARCHIVED_SEQ); e.applied = num(x.APPLIED_SEQ); }
    return [...m.values()].map(e => Object.assign(e, { behind: e.archived !== null && e.applied > 0 ? Math.max(0, e.archived - e.applied) : null,
      problem: !!(e.status && !/^VALID$/i.test(e.status)) || !!(e.error && String(e.error).trim()) || /GAP/i.test(e.gapStatus || '') && !/NO GAP/i.test(e.gapStatus || '') }));
  };
  try {
    const lastDg = dgs.length ? dgs[dgs.length - 1].data : null;
    dr.configured = !!(lastDg && lastDg.configured) || isStandby;
    if (lastDg) { dr.protectionMode = lastDg.protectionMode || null; dr.switchoverStatus = lastDg.switchoverStatus || null; dr.dbUniqueName = lastDg.dbUniqueName || null; }
    if (dgs.length) {
      const ap = dgs.map(x => ({ ts: x.ts, v: parseLag(x.data.applyLag) })).filter(p => p.v !== null), tr = dgs.map(x => ({ ts: x.ts, v: parseLag(x.data.tranLag) })).filter(p => p.v !== null);
      const gapSeries = dgs.map(x => { const ds_ = standbyDestsOf(x.data); let m = 0, bad = 0; for (const d of ds_) { if (d.behind !== null && d.behind > m) m = d.behind; if (d.problem) bad++; } return { ts: x.ts, gap: m, bad, n: ds_.length }; }).filter(g => g.n > 0);   // a snapshot without any standby destination proves nothing
      if (ap.length || tr.length) {
        const as = stats(ap.map(p => p.v)), ts_ = stats(tr.map(p => p.v)), atr = trend(ap, 'max'), ttr = trend(tr, 'max');
        dr.lag = { apply: as ? { nowSec: as.now, p95Sec: as.p95, maxSec: as.max, trend: trendOut(atr) } : null, transport: ts_ ? { nowSec: ts_.now, p95Sec: ts_.p95, maxSec: ts_.max, trend: trendOut(ttr) } : null, points: ds(ap.map(p => [p.ts, p.v]), 120) };
        const mx = Math.max(as ? as.max : 0, ts_ ? ts_.max : 0), p95 = Math.max(as ? as.p95 : 0, ts_ ? ts_.p95 : 0), rising = (atr.ok && atr.plan > 0 && atr.days >= 7 && atr.plan * 30 > 60) || (ttr.ok && ttr.plan > 0 && ttr.days >= 7 && ttr.plan * 30 > 60);
        if (mx >= 900 || p95 >= 300) rec(mx >= 3600 ? 'critical' : 'warning', 'DR', 'Standby lag: Usual High ' + Math.round(p95) + ' s, maximum ' + Math.round(mx) + ' s in the period', 'Apply lag / transport lag measured by Data Guard in the saved snapshots.', 'Check redo transport bandwidth, standby I/O and apply parallelism (the redo rate is ' + (storage.archive ? fmtGb(storage.archive.gbPerDayP95) + '/day Usual High' : 'in the Archive Logs panel') + ').');
        else if (rising) rec('warning', 'DR', 'Standby lag is trending up', 'The lag grows with time in this period - the standby may not keep up with the redo rate later.', 'Check standby I/O and apply capacity before it becomes a gap.');
      }
      const badSamples = gapSeries.filter(g => g.bad > 0).length, maxGap = Math.max.apply(null, gapSeries.map(g => g.gap).concat([0]));
      dr.gaps = { samplesWithGapOrError: badSamples, maxSeqBehind: maxGap, samples: gapSeries.length };
      if (badSamples) rec(badSamples > gapSeries.length * 0.2 ? 'critical' : 'warning', 'DR', 'Redo transport had a gap / destination error in ' + badSamples + ' of ' + gapSeries.length + ' snapshots', 'Largest sequence difference between archived and applied: ' + maxGap + '.', 'Open the Data Guard panel for the destination error; fix the network / standby space first.');
    } else dr.notes.push('No Data Guard history in this period (the Data Guard panel is collected by the background collector).');
    // ---- readiness checklist from the LATEST saved Data Guard response ----
    if (lastDg) {
      const checks = [], add = (check, value, status, action) => checks.push({ check, value, status, action: status === 'ok' ? '' : action });
      const ageMin = Math.round((now - dgs[dgs.length - 1].ts) / 60000), dl = standbyDestsOf(lastDg), primary = !isStandby;
      add('Age of this Data Guard data', ageMin + ' min', ageMin > 180 ? 'warning' : 'ok', 'Old data: check that the background collector is running, then Analyse again.');
      const mem = (lastDg.dgConfigMembers || []).map(x => x.DB_UNIQUE_NAME + (x.DEST_ROLE ? ' (' + x.DEST_ROLE + ')' : ''));
      add('Databases in the Data Guard configuration', mem.length ? mem.join(', ') : 'none listed in V$DATAGUARD_CONFIG', mem.length > 1 ? 'ok' : 'warning', 'Check log_archive_config / the broker configuration.');
      if (primary) {
        if (!dl.length) { add('Standby destination', 'NONE found', 'critical', 'No redo is seen going to a standby, so there may be no DR protection. Check log_archive_dest_n (SERVICE=...) and log_archive_dest_state_n.'); rec('critical', 'DR', 'No standby destination is active', 'The latest Data Guard snapshot has no standby archive destination.', 'Verify log_archive_dest_n / log_archive_dest_state_n and the standby.'); }
        for (const d of dl) {
          add('Redo transport to ' + (d.name || 'destination ' + d.id), (d.status || '?') + (d.gapStatus ? ' · ' + d.gapStatus : '') + (d.error ? ' · ' + d.error : ''), d.problem ? 'critical' : 'ok', 'Fix the destination error / network / standby space. See V$ARCHIVE_DEST_STATUS and the alert log.');
          if (d.problem) rec('critical', 'DR', 'Redo transport problem on ' + (d.name || 'destination ' + d.id), (d.status || '') + ' ' + (d.error || d.gapStatus || ''), 'Fix the destination now: the standby is falling behind.');
          add('Log sequence applied on ' + (d.name || 'destination ' + d.id), d.behind === null ? 'not reported (shipped ' + (d.archived === null ? '?' : d.archived) + ')' : 'shipped ' + d.archived + ', applied ' + d.applied + ' (' + d.behind + ' behind)', d.behind === null ? 'info' : d.behind > 5 ? 'warning' : 'ok', 'Check on the standby that redo apply (MRP) is running.');
        }
        const sw = String(lastDg.switchoverStatus || '');
        add('Switchover status', sw || 'unknown', /TO STANDBY|SESSIONS ACTIVE/i.test(sw) ? 'ok' : 'warning', 'A switchover would not work right now. Check transport and apply, then run DGMGRL: VALIDATE DATABASE <standby>.');
      }
      add('Archive log mode', lastDg.logMode || 'unknown', lastDg.logMode === 'ARCHIVELOG' ? 'ok' : 'critical', 'Data Guard requires ARCHIVELOG mode.');
      const flag = (name, v, good, action) => add(name, v || 'waiting for a new snapshot', !v ? 'info' : good.test(v) ? 'ok' : 'warning', action);
      flag('Force logging', lastDg.forceLogging, /^YES$/i, 'NOLOGGING operations can corrupt standby blocks: ALTER DATABASE FORCE LOGGING.');
      flag('Flashback database', lastDg.flashbackOn, /^YES$/i, 'Without it the old primary usually has to be rebuilt after a failover.');
      flag('Data Guard broker', lastDg.brokerEnabled, /^ENABLED$/i, 'The broker makes switchover and monitoring safer (DGMGRL).');
      add('Protection mode', lastDg.protectionMode || 'unknown', /PERFORMANCE/i.test(lastDg.protectionMode || '') ? 'info' : 'ok', 'MAXIMUM PERFORMANCE is asynchronous: a failover can lose the newest transactions. Confirm this is acceptable for your RPO.');
      if (!dr.lag) add('Apply / transport lag', primary ? 'not reported by a primary' : 'no value', 'info', 'Check on the standby: SELECT name, value, time_computed FROM v$dataguard_stats;');
      dr.checks = checks;
    }
    // what a standby (or a switchover) must be able to hold, computed from THIS database's forecast
    const req = { dataGb: storage.physical ? storage.physical.recommendedGb : null, fraGb: storage.fra ? storage.fra.recommendedGb : null, archiveGbPerDayP95: storage.archive ? storage.archive.gbPerDayP95 : null, instances: memory.instances.map(i => ({ name: i.name, sgaMaxGb: i.sga.maxGb || i.sga.memoryTargetGb, pgaRecommendedGb: i.pga.recommendedGb, hostMemGb: i.host.memGb, cores: i.cores, coresRecommended: i.cpu.coresRecommended })) };
    dr.standbyRequirement = req;
    // peers = the other members of this Data Guard configuration whose history is in the SAME store (only PostgreSQL holds several databases in one table)
    for (const p of (input.peers || [])) {
      try {
        const d = p.snapshot, pn = { scope: p.scope, name: p.name || p.scope, role: d.role || p.role || null, dbUniqueName: d.dbUniqueName || null, ageMin: Math.round((now - p.ts) / 60000), checks: [], severity: 'ok' };
        const add = (what, value, need, unit, okIfGte) => { const sev = value === null || need === null ? 'info' : (okIfGte ? value >= need : value <= need) ? 'ok' : 'warning'; pn.checks.push({ what, have: value === null ? null : rnd(value, 1), need: need === null ? null : rnd(need, 1), unit, severity: sev }); pn.severity = worst(pn.severity, sev); };
        const peerPhys = d.sizes ? num(d.sizes.physical_gb) : null, peerUsable = (d.asm || []).filter(a => !(storage.fra && a.name && storage.fra.name && String(storage.fra.name).replace(/^\+/, '').toUpperCase() === String(a.name).toUpperCase())).reduce((s, a) => s + (num(a.usable_gb) || 0), 0);
        const growthNeed = storage.physical && storage.physical.growthPerDayGb ? storage.physical.growthPerDayGb * H * mult : 0;
        if ((d.asm || []).length) add('usable ASM space for the data (must absorb the forecast growth of ' + H + ' days)', peerUsable, growthNeed, 'GB', true);
        const pf = (d.fra || [])[0]; if (pf && req.fraGb !== null) add('FRA size (primary needs about this much)', num(pf.limit_gb), req.fraGb, 'GB', true);
        const pI = d.instances || [], needSga = Math.max.apply(null, req.instances.map(r => r.sgaMaxGb || 0)), needRam = Math.max.apply(null, req.instances.map(r => r.hostMemGb || 0));
        const haveSga = pI.length ? Math.min.apply(null, pI.map(x => num(x.sga_max_gb) || num(x.memory_target_gb) || 0)) : null, haveRam = pI.length ? Math.min.apply(null, pI.map(x => num(x.host_mem_gb) || 0)) : null;
        if (needSga > 0 && haveSga !== null) add('SGA of the smallest standby instance (the primary uses up to ' + rnd(needSga, 1) + ' GB)', haveSga, needSga, 'GB', true);
        if (needRam > 0 && haveRam !== null) add('RAM of the smallest standby node (primary node has up to ' + rnd(needRam, 1) + ' GB)', haveRam, needRam * 0.95, 'GB', true);
        if (pn.ageMin > 180) { pn.checks.push({ what: 'the snapshot of this member is ' + pn.ageMin + ' min old', severity: 'warning' }); pn.severity = worst(pn.severity, 'warning'); }
        dr.peers.push(pn);
        const failed = pn.checks.filter(c => c.severity === 'warning' && c.need !== undefined);
        if (failed.length) rec('warning', 'DR', 'Standby ' + pn.name + ' is smaller than the primary needs', failed.map(c => c.what + ': has ' + c.have + ' ' + c.unit + ', needs about ' + c.need + ' ' + c.unit).join('; '), 'After a switchover the standby must carry the primary\'s data growth and workload: add storage / memory on the standby.');
      } catch (_) { /* a broken peer never breaks the report */ }
    }
    if (dr.configured && !dr.peers.length) dr.notes.push(isStandby ? 'This is a standby. For the primary / standby comparison, the primary must be ticked in History Manager -> Databases to store and PostgreSQL must be the history store (all databases are then in one table). With the Oracle table each database keeps its own history and a standby that is mounted / read-only cannot store snapshots at all.' : 'The standby\'s own storage and memory are not in this history (with the Oracle table each database keeps only its own history; PostgreSQL keeps all registered databases in one table and then the comparison appears here). The sizes the standby must have are listed above as "Standby must hold".');
  } catch (e) { warnings.push('DR analysis failed: ' + (e && e.message)); }

  // ═════════════════════════ WORKLOAD: DB load (AAS), I/O, redo — cluster-wide ═════════════════════════
  const workload = { available: false, aas: null, io: null, redo: null, series: null };
  try {
    const perTs = cap.map(s => { const is = (s.data.instances || []); const sum = k => { let t = 0, any = false; for (const i of is) { const v = num(i[k]); if (v !== null) { t += v; any = true; } } return any ? t : null; };
      return { ts: s.ts, aas: sum('aas'), aasMax: sum('aas_max'), iops: (() => { const a = sum('iops_r'), b = sum('iops_w'); return a === null && b === null ? null : (a || 0) + (b || 0); })(), iopsMax: sum('iops_max'),
        mbps: (() => { const a = sum('mbps_r'), b = sum('mbps_w'); return a === null && b === null ? null : (a || 0) + (b || 0); })(), mbpsMax: sum('mbps_max'), redo: sum('redo_mbps'), redoMax: sum('redo_mbps_max'), tps: sum('tps'), exec: sum('exec_ps'), logons: sum('logons_ps'), cores: is.reduce((a, i) => a + (num(i.cpu_count) || 0), 0) }; });
    const col = k => perTs.map(p => ({ ts: p.ts, v: p[k] })).filter(p => p.v !== null);
    const sv = k => col(k).map(p => p.v);
    const cores = perTs.length ? perTs[perTs.length - 1].cores : 0;
    const aS = stats(sv('aas')), aM = stats(sv('aasMax')), iS = stats(sv('iops')), iM = stats(sv('iopsMax')), mS = stats(sv('mbps')), mM = stats(sv('mbpsMax')), rS = stats(sv('redo')), rM = stats(sv('redoMax'));
    if (aS || iS || mS || rS) {
      workload.available = true;
      if (aS) { const tr = trend(col('aas'), 'max'), peak = Math.max(aS.max, aM ? aM.max : 0), p95 = aS.p95, proj = p95 + (tr.ok ? tr.plan * H : 0), per = cores > 0 ? p95 / cores * 100 : null, projPer = cores > 0 ? proj / cores * 100 : null;
        const sev = per === null ? 'ok' : (per >= 85 || projPer >= 100) ? 'critical' : (per >= 60 || projPer >= 80) ? 'warning' : 'ok';
        workload.aas = { p95: rnd(p95, 2), peak: rnd(peak, 2), avg: rnd(aS.avg, 2), cores, p95PctOfCores: rnd(per, 0), projectedP95: rnd(proj, 2), projectedPctOfCores: rnd(projPer, 0), trend: trendOut(tr), severity: sev };
        if (sev !== 'ok') rec(sev, 'CPU', 'Database load (Average Active Sessions) is high for the CPU count', 'AAS Usual High ' + rnd(p95, 1) + ' (peak ' + rnd(peak, 1) + ') on ' + cores + ' CPU(s) = ' + rnd(per, 0) + '% of the cores' + (projPer > per + 1 ? ', ~' + rnd(projPer, 0) + '% in ' + H + ' days' : ''), 'AAS above the CPU count means sessions queue for CPU or I/O. Tune the top SQL first (AWR / ASH); add CPUs only if the load is real work.', 'aas', null); }
      if (iS || mS) { const trI = trend(col('iops'), 'max'), trM = trend(col('mbps'), 'max');
        const grow = (p, tr) => p === null ? null : p + (tr.ok ? tr.plan * H : 0);
        workload.io = { iopsP95: iS ? rnd(iS.p95, 0) : null, iopsPeak: iS ? rnd(Math.max(iS.max, iM ? iM.max : 0), 0) : null, mbpsP95: mS ? rnd(mS.p95, 1) : null, mbpsPeak: mS ? rnd(Math.max(mS.max, mM ? mM.max : 0), 1) : null,
          iopsProjectedP95: iS ? rnd(grow(iS.p95, trI), 0) : null, mbpsProjectedP95: mS ? rnd(grow(mS.p95, trM), 1) : null, iopsPlanFor: iS ? Math.ceil(grow(Math.max(iS.p95, 0), trI) * mult / 100) * 100 : null, mbpsPlanFor: mS ? Math.ceil(grow(mS.p95, trM) * mult) : null,
          trendIops: trendOut(trI), trendMbps: trendOut(trM), severity: 'ok', note: 'The storage array / ASM disk limit is not visible to the database: compare "plan for" with the IOPS and MB/s your storage is rated for.' };
        const g1 = iS && iS.p95 > 0 ? grow(iS.p95, trI) / iS.p95 : 1, g2 = mS && mS.p95 > 0 ? grow(mS.p95, trM) / mS.p95 : 1;
        if (Math.max(g1, g2) >= 1.5) { workload.io.severity = 'warning'; rec('warning', 'Storage', 'I/O load is growing fast', 'IOPS Usual High ' + (iS ? Math.round(iS.p95) : '-') + ' -> ~' + (iS ? Math.round(grow(iS.p95, trI)) : '-') + ', throughput Usual High ' + (mS ? rnd(mS.p95, 0) : '-') + ' -> ~' + (mS ? rnd(grow(mS.p95, trM), 0) : '-') + ' MB/s in ' + H + ' days', 'Check that the storage can deliver this: ask the storage team for the rated IOPS / MB/s of the LUNs or disk groups.', 'io', null); } }
      const tS = stats(sv('tps')), eS = stats(sv('exec')), lS = stats(sv('logons'));
      if (tS || eS) { const tt = tS ? trend(col('tps'), 'max') : null, et = eS ? trend(col('exec'), 'max') : null;
        const mon = (st, tr) => st && tr && tr.ok && st.avg > 0 ? rnd(tr.plan * 30 / st.avg * 100, 1) : null;
        workload.tx = { tpsP95: tS ? rnd(tS.p95, 1) : null, tpsPeak: tS ? rnd(tS.max, 1) : null, tpsAvg: tS ? rnd(tS.avg, 1) : null, execP95: eS ? rnd(eS.p95, 0) : null, logonsP95: lS ? rnd(lS.p95, 1) : null,
          tpsGrowthPctPerMonth: mon(tS, tt), execGrowthPctPerMonth: mon(eS, et), trendTps: tt ? trendOut(tt) : null, note: 'Business workload. If it grows faster than the database size, the load per transaction is rising; if it is flat while the data grows, the growth is data retention.' }; }
      if (rS) { const tr = trend(col('redo'), 'max'), avgGbDay = rS.avg * 86400 / 1024;
        workload.redo = { mbpsAvg: rnd(rS.avg, 3), mbpsP95: rnd(rS.p95, 3), mbpsPeak: rnd(Math.max(rS.max, rM ? rM.max : 0), 2), gbPerDayAvg: rnd(avgGbDay, 1), trend: trendOut(tr), note: 'Redo rate drives archive-log volume, FRA size and the network needed to the standby.' }; }
      const pk = (k, d) => dsMax(col(k).map(p => [p.ts, rnd(p.v, d)]), 120);
      workload.series = { aasMax: pk('aasMax', 2), iopsMax: pk('iopsMax', 0), mbpsMax: pk('mbpsMax', 1), redoMax: pk('redoMax', 3), aas: ds(col('aas').map(p => [p.ts, rnd(p.v, 2)]), 120), iops: ds(col('iops').map(p => [p.ts, Math.round(p.v)]), 120), mbps: ds(col('mbps').map(p => [p.ts, rnd(p.v, 1)]), 120), redo: ds(col('redo').map(p => [p.ts, rnd(p.v, 3)]), 120), tps: ds(col('tps').map(p => [p.ts, rnd(p.v, 1)]), 120) };
    }
  } catch (e) { warnings.push('workload analysis failed: ' + (e && e.message)); }

  // ═════════════════════════ summary ═════════════════════════
  { const merged = [], idx = new Map();
    for (const r of recs) {
      if (!r.kind) { merged.push(r); continue; }
      const k = r.kind; let m = idx.get(k);
      if (!m) { m = { severity: r.severity, area: r.area, title: r.title, kind: r.kind, where: [], d: [], a: [] }; idx.set(k, m); merged.push(m); }
      m.severity = worst(m.severity, r.severity); m.where.push(r.where); m.d.push(r.detail); m.a.push(r.action);
    }
    recs.length = 0;
    for (const m of merged) {
      if (!m.kind) { recs.push(m); continue; }
      const sameAct = m.a.every(x => x === m.a[0]);
      recs.push({ severity: m.severity, area: m.area, title: m.title, where: m.where, detail: m.where.map((w, i) => (m.where.length > 1 || w ? w + ': ' : '') + m.d[i]).join(' | '), action: sameAct ? m.a[0] : m.where.map((w, i) => w + ': ' + m.a[i]).join(' | ') });
    }
  }
  recs.sort((a, b) => (sevRank[b.severity] - sevRank[a.severity]));
  const counts = { critical: 0, warning: 0, info: 0 }; recs.forEach(r => { if (counts[r.severity] !== undefined) counts[r.severity]++; });
  const overall = counts.critical ? 'critical' : counts.warning ? 'warning' : 'ok';
  const soon = storage.tablespaces.filter(t => t.daysToLimit !== null).sort((a, b) => a.daysToLimit - b.daysToLimit)[0] || null;
  const summary = { overall, counts, horizonDays: H, headroomPct: Math.round(hr * 100), trendAvailable: trendOK,
    dataUsedGb: storage.data ? storage.data.usedGb : null, dataGrowthPerDayGb: storage.data ? storage.data.growthPerDayGb : null, dataGrowthPerMonthGb: storage.data ? storage.data.growthPerMonthGb : null, dataRecommendedGb: storage.data ? storage.data.recommendedGb : null,
    physicalGb: storage.physical ? storage.physical.nowGb : null, physicalRecommendedGb: storage.physical ? storage.physical.recommendedGb : null,
    firstToFill: soon ? { tablespace: soon.name, days: soon.daysToLimit } : null,
    archiveGbPerDayP95: storage.archive ? storage.archive.gbPerDayP95 : null, instances: memory.instances.length, isRAC: meta.isRAC || memory.instances.length > 1 };
  const assumptions = [].concat(storage.data && storage.data.awr ? ['Total database growth is measured from AWR month-end used space (' + storage.data.awr.firstMonth + ' to ' + storage.data.awr.lastMonth + ', ' + storage.data.awr.spanDays + ' days, ' + storage.data.awr.confidence + ' confidence) because it covers a longer period than the saved snapshots; it replaced ' + (storage.data.awr.replacedSavedGrowthPerMonthGb === null ? 'the short-history trend' : storage.data.awr.replacedSavedGrowthPerMonthGb + ' GB/month from the saved snapshots') + '. Each tablespace and each place (mount point / disk group) is scaled to this total, keeping the proportions of the saved per-tablespace trends.'] : []).concat(['Growth per day (saved snapshots) = a robust trend (Theil-Sen / least-squares / recent period, depending on how much history there is) - a single one-off jump such as a bulk load is not extrapolated; a shrinking trend is planned as "no growth".',
    'Forecast = current + growth/day x ' + H + ' days; recommended size = forecast x ' + (1 + hr).toFixed(2) + ' (' + Math.round(hr * 100) + '% headroom).',
    'Days-to-full uses the real ceiling: MAXSIZE when autoextend is ON, the allocated size when it is OFF, usable (after mirroring) free space for ASM.',
    'Memory, sessions, processes and CPU are judged by the Usual High and the PEAK of the saved snapshots, not by the average. Linux "free" memory is not used (page cache makes it misleading).',
    'A trend is shown only with at least 3 different days of data. Memory, sessions, processes and CPU are NOT extrapolated into the future until there are at least 7 days of history (before that only the peaks are judged). Filesystem (non-ASM) free space is read live over SSH and has no forecast.']);
  const result = { ok: true, generatedAt: now, period: { days, horizonDays: H, headroomPct: Math.round(hr * 100), from: now - days * DAY, to: now }, quality, meta, summary, storage, memory, workload, dr, recommendations: recs, assumptions, warnings };
  try { result.conclusion = conclude(result, { H, hr, now, lead: o.leadDays || 30 }); } catch (e) { warnings.push('conclusion failed: ' + (e && e.message)); result.conclusion = null; }
  return result;
}

// request parameters, validated (shared by both stores)
// ═════════════════════════ DBA CONCLUSION: scorecard, what to provision & by when, verdict text, method with the real numbers ═════════════════════════
const fN1 = v => v === null || v === undefined ? '-' : String(Math.round(v * 10) / 10);
function conclude(r, ctx) {
  const H = ctx.H, hr = ctx.hr, lead = ctx.lead, now = ctx.now, st = r.storage, mem = r.memory, dr = r.dr, wl = r.workload || {}, q = r.quality;
  const rows = [], prov = [];
  const R = sevRank;
  const pctS = v => v === null || v === undefined ? '-' : rnd(v, 0) + '%';
  const add = o => rows.push(Object.assign({ runwayDays: null, status: 'ok', now: '-', peak: '-', growth: '-', forecast: '-', limit: '-', verdict: '' }, o));
  const need = (sev, area, what, how, runway, extra) => { // order-by date = the date the limit is reached minus the lead time (procurement / change window)
    const days = runway === null || runway === undefined ? (sev === 'critical' ? 0 : sev === 'warning' ? Math.max(0, 30 - lead) : null) : Math.max(0, runway - lead);
    prov.push(Object.assign({ severity: sev, area, what, how, runwayDays: runway === undefined ? null : runway, orderInDays: days, orderByTs: days === null ? null : now + days * DAY }, extra || {}));
  };
  const rw = (limit, cur, perDay) => perDay > 0 ? (limit > cur ? (limit - cur) / perDay : 0) : null;

  // ───── storage ─────
  const perm = st.tablespaces.filter(t => t.contents !== 'UNDO' && t.contents !== 'TEMPORARY');
  if (perm.length) {
    const sum = k => perm.reduce((a, t) => a + (t[k] || 0), 0), w = perm.reduce((a, t) => (R[t.severity] || 0) > (R[a.severity] || 0) || ((R[t.severity] || 0) === (R[a.severity] || 0) && (t.daysToLimit !== null && (a.daysToLimit === null || t.daysToLimit < a.daysToLimit))) ? t : a, perm[0]);
    const sevAll = perm.reduce((a, t) => worst(a, t.severity), 'ok'), run = perm.filter(t => t.daysToLimit !== null).reduce((a, t) => a === null || t.daysToLimit < a ? t.daysToLimit : a, null);
    add({ group: 'Storage', item: 'Tablespaces (data)', now: fmtGb(st.data ? st.data.usedGb : sum('usedGb')), peak: st.data && st.data.points && st.data.points.length ? fmtGb(Math.max.apply(null, st.data.points.map(p => p[1]))) : '-', growth: st.data && st.data.growthPerDayGb !== null ? '+' + fmtGb(st.data.growthPerDayGb) + '/day' : 'no trend yet', forecast: st.data && st.data.projectedHorizonGb ? fmtGb(st.data.projectedHorizonGb) : '-', limit: 'allocated ' + fmtGb(sum('allocGb')) + ' · MAXSIZE total ' + fmtGb(sum('limitGb')) + ' (the disk free space is the real ceiling - see Database growth vs available space)', runwayDays: run, status: sevAll,
      verdict: sevAll === 'ok' ? 'Every tablespace stays within its limit for ' + H + ' days.' : w.name + ' is ' + pctS(w.pctOfLimit) + ' of its limit' + (w.daysToLimit !== null ? ' and fills in ~' + fmtDays(w.daysToLimit) : '') + '.' });
    for (const t of perm) if (t.severity !== 'ok') add({ group: 'Storage', item: 'Tablespace ' + t.name, now: fmtGb(t.usedGb) + ' of ' + fmtGb(t.limitGb) + ' (' + pctS(t.pctOfLimit) + ')', peak: '-', growth: t.growthPerDayGb === null ? 'no trend yet' : '+' + fmtGb(t.growthPerDayGb) + '/day', forecast: t.projectedGb ? fmtGb(t.projectedGb.horizon) : '-', limit: (t.autoextend ? 'MAXSIZE ' : 'allocated ') + fmtGb(t.limitGb), runwayDays: t.daysToLimit, status: t.severity, verdict: t.notes && t.notes.length ? t.notes.join('; ') : pctS(t.pctOfLimit) + ' of its limit.' });
    if (st.sizeSummary && (st.sizeSummary.logicalGb !== null || st.sizeSummary.physicalGb !== null)) add({ group: 'Storage', item: 'Database size (logical / physical)', now: 'logical ' + fmtGb(st.sizeSummary.logicalGb) + ' · physical ' + fmtGb(st.sizeSummary.physicalGb), growth: st.data && st.data.growthPerDayGb !== null ? '+' + fmtGb(st.data.growthPerDayGb * 30) + '/month (data)' : 'no trend yet', forecast: st.data && st.data.projectedHorizonGb ? 'logical ' + fmtGb(st.data.projectedHorizonGb) : '-', limit: 'datafiles ' + fmtGb(st.sizeSummary.datafileGb) + ' + temp ' + fmtGb(st.sizeSummary.tempfileGb) + ' + redo ' + fmtGb(st.sizeSummary.redoGb), status: 'ok', verdict: 'Logical = data really stored; physical = all database files on disk.' });
    for (const t of perm) if (t.extraNeededGb > 0) need(t.severity === 'ok' ? 'info' : t.severity, 'Storage', 'Tablespace ' + t.name + ': ' + (t.autoextend ? 'raise MAXSIZE / add datafiles' : 'add datafiles') + ' to reach ' + fmtGb(t.recommendedLimitGb) + ' (+' + fmtGb(t.extraNeededGb) + ')', 'Needed for the ' + H + '-day forecast ' + fmtGb(t.projectedGb ? t.projectedGb.horizon : null) + ' + ' + Math.round(hr * 100) + '% headroom.', t.daysToLimit);
  }
  for (const t of st.tablespaces.filter(t => t.contents === 'UNDO')) {
    add({ group: 'Storage', item: 'UNDO ' + t.name, now: fmtGb(t.usedGb), peak: fmtGb(t.peakUsedGb), growth: 'judged by peak', forecast: '-', limit: fmtGb(t.limitGb), status: t.severity, verdict: t.severity === 'ok' ? 'Peak use ' + pctS(t.limitGb ? t.peakUsedGb / t.limitGb * 100 : null) + ' of the limit.' : 'Undo peak is close to the limit - long queries / big transactions can fail (ORA-30036).' });
    if (t.extraNeededGb > 0) need(t.severity === 'ok' ? 'info' : t.severity, 'Storage', 'UNDO ' + t.name + ': size to ' + fmtGb(t.recommendedLimitGb), 'Peak use plus headroom.', null);
  }
  if (st.temp.length) { const w = st.temp.reduce((a, t) => (t.peakPctOfLimit || 0) > (a.peakPctOfLimit || 0) ? t : a, st.temp[0]), sev = st.temp.reduce((a, t) => worst(a, t.severity), 'ok');
    add({ group: 'Storage', item: 'TEMP', now: fmtGb(w.usedNowGb), peak: fmtGb(w.peakUsedGb), growth: 'judged by peak', forecast: '-', limit: fmtGb(w.limitGb), status: sev, verdict: sev === 'ok' ? 'Peak use ' + pctS(w.peakPctOfLimit) + ' of the limit.' : 'TEMP peak ' + pctS(w.peakPctOfLimit) + ' of the limit: big sorts / hash joins can fail (ORA-1652).' });
    for (const t of st.temp) if (t.recommendedGb > (t.limitGb || 0)) need(t.severity === 'ok' ? 'info' : t.severity, 'Storage', 'TEMP ' + t.name + ': size to ' + fmtGb(t.recommendedGb), 'Peak use plus headroom.', null); }
  if (st.asm.length) { const w = st.asm.reduce((a, g) => (R[g.severity] || 0) > (R[a.severity] || 0) || ((R[g.severity] || 0) === (R[a.severity] || 0) && g.daysToFull !== null && (a.daysToFull === null || g.daysToFull < a.daysToFull)) ? g : a, st.asm[0]), sev = st.asm.reduce((a, g) => worst(a, g.severity), 'ok'), run = st.asm.filter(g => g.daysToFull !== null).reduce((a, g) => a === null || g.daysToFull < a ? g.daysToFull : a, null);
    for (const g of st.asm) add({ group: 'Storage', item: 'ASM ' + g.name + (g.redundancy ? ' (' + g.redundancy.toLowerCase() + ')' : ''), now: 'used ' + fmtGb(g.usedGb) + ' of ' + fmtGb(g.totalGb) + ' raw; usable free ' + fmtGb(g.usableGb) + ' (' + pctS(g.usableFreePct) + ')', growth: g.growthPerDayGb !== null ? '+' + fmtGb(g.growthPerDayGb * 30) + '/month (' + g.growthSource + ')' : 'no trend yet', forecast: g.needGbForHorizon !== null ? 'needs ' + fmtGb(g.needGbForHorizon) + ' usable' : '-', limit: fmtGb(g.totalGb) + ' raw / ' + fmtGb(g.usableTotalGb) + ' usable', runwayDays: g.daysToFull, status: g.severity, verdict: g.severity === 'ok' ? 'Usable space (after mirroring) is enough for ' + H + ' days.' : 'Runs out of usable space in ~' + fmtDays(g.daysToFull) + (g.offlineDisks ? '; ' + g.offlineDisks + ' disk(s) offline' : '') + '.' });
    for (const g of st.asm) if (g.needGbForHorizon !== null && g.usableGb !== null && g.needGbForHorizon > g.usableGb) need(g.severity === 'ok' ? 'info' : g.severity, 'Storage', 'ASM ' + g.name + ': add ' + fmtGb(g.needGbForHorizon - g.usableGb) + ' usable space (disks)', 'Forecast growth over ' + H + ' days + headroom is ' + fmtGb(g.needGbForHorizon) + ' but only ' + fmtGb(g.usableGb) + ' is usable now. Remember mirroring: add raw disks = usable x ' + (/HIGH/i.test(g.redundancy || '') ? '3' : /NORMAL/i.test(g.redundancy || '') ? '2' : '1') + '.', g.daysToFull); }
  if (st.fra) { const f = st.fra;
    add({ group: 'Storage', item: 'FRA / recovery area', now: fmtGb(f.effectiveUsedGb) + ' (' + pctS(f.pctEffective) + ')', growth: f.growthPerDayGb !== null ? '+' + fmtGb(f.growthPerDayGb) + '/day' : 'no trend yet', forecast: f.recommendedGb !== null ? 'plan ' + fmtGb(f.recommendedGb) : '-', limit: fmtGb(f.limitGb), runwayDays: f.daysToFull, status: f.severity, verdict: f.severity === 'ok' ? 'Used space (after reclaimable) is ' + pctS(f.pctEffective) + ' of the limit.' : 'FRA ' + pctS(f.pctEffective) + ' full - the database can hang when archiving stops (ORA-19809 / ORA-00257).' });
    if (f.recommendedGb !== null && f.recommendedGb > f.limitGb) need(f.severity === 'ok' ? 'info' : f.severity, 'Storage', 'FRA: raise db_recovery_file_dest_size to ' + fmtGb(f.recommendedGb), 'Archive logs ' + (st.archive ? fmtGb(st.archive.gbPerDayP95) + '/day (Usual High)' : '') + ' x retention + a backup set.', f.daysToFull); }
  if (st.datafiles && st.datafiles.max) add({ group: 'Storage', item: 'Datafile count', now: st.datafiles.count + ' files', limit: 'db_files ' + st.datafiles.max, status: st.datafiles.severity || 'ok', verdict: st.datafiles.severity && st.datafiles.severity !== 'ok' ? 'The number of datafiles is near db_files (restart needed to raise it).' : st.datafiles.count + ' of ' + st.datafiles.max + ' datafiles used (' + pctS(st.datafiles.pct) + ').' });

  // ───── memory / sessions / CPU ─────
  const ins = mem.instances || [], worstBy = (f, hi) => ins.reduce((a, i) => a === null || (hi ? f(i) > f(a) : f(i) < f(a)) ? i : a, null);
  if (ins.length) {
    const pg = worstBy(i => i.pga.peakPctOfLimit || 0, true), sess = worstBy(i => i.sessions.pctOfLimit || 0, true), prc = worstBy(i => i.processes.pctOfLimit || 0, true), ho = worstBy(i => i.host.oraclePctOfHost || 0, true), cp = worstBy(i => i.cpu.p95Pct || 0, true);
    const sev = k => ins.reduce((a, i) => worst(a, i[k].severity), 'ok');
    const iname = (i) => ins.length > 1 ? ' (' + i.name + ')' : '';
    if (pg && pg.pga.peakGb) { const s = sev('pga'); add({ group: 'Memory', item: 'PGA' + iname(pg), now: fmtGb(pg.pga.nowGb), peak: fmtGb(pg.pga.peakGb), growth: pg.pga.trend && pg.pga.trend.ok ? '+' + fmtGb(pg.pga.trend.perDay) + '/day' : '-', forecast: fmtGb(pg.pga.projectedGb), limit: 'pga_aggregate_limit ' + fmtGb(pg.pga.limitGb), runwayDays: pg.pga.limitGb && pg.pga.trend && pg.pga.trend.ok ? rw(pg.pga.limitGb, pg.pga.peakGb, pg.pga.trend.perDay) : null, status: s, verdict: s === 'ok' ? 'Peak is ' + pctS(pg.pga.peakPctOfLimit) + ' of the limit.' : 'Peak PGA ' + pctS(pg.pga.peakPctOfLimit) + ' of the limit: sessions get ORA-04036 when it is reached.' });
      for (const i of ins) if (i.pga.recommendedGb && i.pga.limitGb && i.pga.recommendedGb > i.pga.limitGb) need(i.pga.severity === 'ok' ? 'info' : i.pga.severity, 'Memory', 'Instance ' + i.name + ': raise pga_aggregate_limit to ~' + fmtGb(i.pga.recommendedGb), 'Peak PGA ' + fmtGb(i.pga.peakGb) + ' grown with the session trend + headroom. Check the host RAM first.', null); }
    if (sess && sess.sessions.limit) { const s = sev('sessions'); add({ group: 'Memory', item: 'Sessions' + iname(sess), now: String(sess.sessions.nowCount === null ? '-' : Math.round(sess.sessions.nowCount)), peak: String(sess.sessions.peak) + ' (Usual High ' + sess.sessions.p95 + ')', growth: sess.sessions.trend && sess.sessions.trend.ok ? '+' + rnd(sess.sessions.trend.perDay, 1) + '/day' : '-', forecast: String(sess.sessions.projected), limit: 'SESSIONS ' + sess.sessions.limit, runwayDays: sess.sessions.trend && sess.sessions.trend.ok ? rw(sess.sessions.limit, sess.sessions.peak, sess.sessions.trend.perDay) : null, status: s, verdict: s === 'ok' ? 'Peak is ' + pctS(sess.sessions.pctOfLimit) + ' of the limit.' : 'Peak ' + pctS(sess.sessions.pctOfLimit) + ' of SESSIONS: new logins fail with ORA-00018 at the limit.' });
      for (const i of ins) if (i.sessions.recommendedLimit && i.sessions.limit && i.sessions.recommendedLimit > i.sessions.limit) need(i.sessions.severity === 'ok' ? 'info' : i.sessions.severity, 'Memory', 'Instance ' + i.name + ': raise SESSIONS / PROCESSES to ' + i.sessions.recommendedLimit + ' (restart needed for PROCESSES)', 'Peak sessions grown by the trend + headroom.', null); }
    if (prc && prc.processes.limit) { const s = sev('processes'); add({ group: 'Memory', item: 'Processes' + iname(prc), now: prc.processes.nowCount === null || prc.processes.nowCount === undefined ? '-' : String(Math.round(prc.processes.nowCount)), peak: String(prc.processes.peak), growth: prc.processes.trend && prc.processes.trend.ok ? '+' + rnd(prc.processes.trend.perDay, 1) + '/day' : '-', forecast: String(prc.processes.projected), limit: 'PROCESSES ' + prc.processes.limit, runwayDays: prc.processes.trend && prc.processes.trend.ok ? rw(prc.processes.limit, prc.processes.peak, prc.processes.trend.perDay) : null, status: s, verdict: s === 'ok' ? 'Peak is ' + pctS(prc.processes.pctOfLimit) + ' of the limit.' : 'Peak ' + pctS(prc.processes.pctOfLimit) + ' of PROCESSES (ORA-00020 at the limit).' }); }
    if (ho && ho.host.memGb) { const s = sev('host'); add({ group: 'Memory', item: 'SGA + PGA vs host RAM' + iname(ho), now: fmtGb(ho.host.oracleMemGb) + ' of ' + fmtGb(ho.host.memGb), growth: '-', forecast: pctS(ho.host.oraclePctOfHost) + ' of RAM', limit: '80% of RAM is the safe maximum', status: s, verdict: s === 'ok' ? 'Oracle uses ' + pctS(ho.host.oraclePctOfHost) + ' of the RAM - room left for the OS.' : 'Oracle memory is ' + pctS(ho.host.oraclePctOfHost) + ' of the RAM: swapping risk.' });
      for (const i of ins) if (i.host.oracleMemGb && i.host.memGb && i.host.oracleMemGb / i.host.memGb > 0.8) need(i.host.severity === 'ok' ? 'info' : i.host.severity, 'Memory', 'Node ' + i.name + ': RAM to ~' + Math.ceil(i.host.oracleMemGb / 0.75 / 8) * 8 + ' GB (or reduce SGA / PGA)', 'SGA + PGA must stay under about 75-80% of the RAM.', null); }
    if (cp && cp.cpu.p95Pct !== null) { const s = sev('cpu'); add({ group: 'CPU & load', item: 'Host CPU' + iname(cp), now: '-', peak: 'Usual High ' + pctS(cp.cpu.p95Pct) + ' / max ' + pctS(cp.cpu.peakPct), growth: cp.cpu.trend && cp.cpu.trend.ok ? '+' + rnd(cp.cpu.trend.perDay, 2) + ' pt/day' : '-', forecast: pctS(cp.cpu.projectedP95Pct), limit: '70% Usual High (85% critical)', runwayDays: cp.cpu.trend && cp.cpu.trend.ok ? rw(70, cp.cpu.p95Pct, cp.cpu.trend.perDay) : null, status: s, verdict: s === 'ok' ? 'CPU Usual High ' + pctS(cp.cpu.p95Pct) + ', there is room.' : 'CPU Usual High ' + pctS(cp.cpu.p95Pct) + ' -> ' + pctS(cp.cpu.projectedP95Pct) + ' in ' + H + ' days.' });
      for (const i of ins) if (i.cpu.coresRecommended && i.cores && i.cpu.coresRecommended > i.cores) need(i.cpu.severity === 'ok' ? 'info' : i.cpu.severity, 'CPU', 'Node ' + i.name + ': ' + i.cpu.coresRecommended + ' CPUs instead of ' + i.cores, 'Sized so the forecast Usual High stays at about 70% (leaves room for peaks and a node failure).', cp.cpu.trend && cp.cpu.trend.ok ? rw(85, cp.cpu.p95Pct, cp.cpu.trend.perDay) : null); }
  }
  if (wl.aas) add({ group: 'CPU & load', item: 'DB load (Average Active Sessions)', now: '-', peak: 'Usual High ' + rnd(wl.aas.p95, 1) + ' / max ' + rnd(wl.aas.peak, 1), growth: wl.aas.trend && wl.aas.trend.ok ? '+' + rnd(wl.aas.trend.perDay, 2) + '/day' : '-', forecast: rnd(wl.aas.projectedP95, 1) + ' (' + pctS(wl.aas.projectedPctOfCores) + ' of cores)', limit: wl.aas.cores + ' CPU(s)', status: wl.aas.severity, verdict: wl.aas.severity === 'ok' ? 'Load is ' + pctS(wl.aas.p95PctOfCores) + ' of the CPUs.' : 'Load is ' + pctS(wl.aas.p95PctOfCores) + ' of the CPUs: sessions are waiting for CPU / I/O.' });
  if (wl.io) add({ group: 'CPU & load', item: 'I/O (cluster)', now: '-', peak: 'Usual High ' + (wl.io.iopsP95 === null ? '-' : Math.round(wl.io.iopsP95)) + ' IOPS, ' + (wl.io.mbpsP95 === null ? '-' : rnd(wl.io.mbpsP95, 0)) + ' MB/s', growth: wl.io.trendMbps && wl.io.trendMbps.ok ? '+' + rnd(wl.io.trendMbps.perDay, 2) + ' MB/s per day' : '-', forecast: (wl.io.iopsPlanFor === null ? '-' : Math.round(wl.io.iopsPlanFor)) + ' IOPS, ' + (wl.io.mbpsPlanFor === null ? '-' : wl.io.mbpsPlanFor) + ' MB/s (plan for)', limit: 'storage rating (not visible to Oracle)', status: wl.io.severity, verdict: wl.io.severity === 'ok' ? 'No fast growth. Compare the "plan for" numbers with what your storage is rated for.' : 'I/O is growing fast - confirm the storage can deliver the forecast.' });
  if (wl.redo) add({ group: 'CPU & load', item: 'Redo generation', now: rnd(wl.redo.mbpsAvg, 2) + ' MB/s avg', peak: 'Usual High ' + rnd(wl.redo.mbpsP95, 2) + ' / max ' + rnd(wl.redo.mbpsPeak, 1) + ' MB/s', growth: '~' + fmtGb(wl.redo.gbPerDayAvg) + '/day', forecast: '-', limit: '-', status: 'ok', verdict: 'Drives archive volume, FRA and the bandwidth to the standby (needs at least ' + rnd(wl.redo.mbpsPeak * 8, 0) + ' Mbit/s at the peak).' });

  if (wl.tx && wl.tx.tpsP95 !== null) add({ group: 'CPU & load', item: 'Transactions (business growth)', now: fN1(wl.tx.tpsAvg) + ' TPS avg', peak: 'Usual High ' + fN1(wl.tx.tpsP95) + ' / max ' + fN1(wl.tx.tpsPeak) + ' TPS', growth: wl.tx.tpsGrowthPctPerMonth === null ? 'no trend yet' : (wl.tx.tpsGrowthPctPerMonth >= 0 ? '+' : '') + wl.tx.tpsGrowthPctPerMonth + '% per month', forecast: '-', limit: '-', status: 'ok', verdict: 'Shows whether the workload itself is growing; use it to judge if CPU / I/O growth is real business growth.' });
  if (st.redoLogs) { const L = st.redoLogs; add({ group: 'Storage', item: 'Redo log switches', now: L.switchesPerHourAvg + ' per hour avg', peak: 'Usual High ' + L.switchesPerHourP95 + ' / max ' + L.switchesPerHourPeak + ' per hour', growth: '-', forecast: L.recommendedSizeMb ? 'log size ~' + L.recommendedSizeMb + ' MB' : '-', limit: 'logs are ' + L.sizeMb + ' MB, target <= 12 switches per hour', status: L.severity, verdict: L.severity === 'ok' ? 'Redo logs are large enough for the peak redo rate.' : 'Logs are too small for the peak: ' + L.switchesPerHourP95 + ' switches per hour (Usual High).' });
    if (L.recommendedSizeMb) need(L.severity === 'ok' ? 'info' : L.severity, 'Storage', 'Redo logs: create groups of ~' + L.recommendedSizeMb + ' MB (now ' + L.sizeMb + ' MB)', 'Aim for about 4 log switches per hour at the peak.', null); }
  if (st.backup && st.backup.severity) add({ group: 'Backup & protection', item: 'RMAN backups', now: st.backup.failed24 + ' failed in 24 h', peak: st.backup.elapsedMaxMin ? 'longest job ' + st.backup.elapsedMaxMin + ' min' : '-', growth: st.backup.elapsedTrend && st.backup.elapsedTrend.ok ? '+' + rnd(st.backup.elapsedTrend.perDay, 2) + ' min/day' : '-', forecast: st.backup.elapsedProjectedMin ? '~' + st.backup.elapsedProjectedMin + ' min' : '-', limit: 'last good DB backup ' + (st.backup.lastOkHoursAgo === null || st.backup.lastOkHoursAgo === undefined ? '?' : rnd(st.backup.lastOkHoursAgo, 0) + ' h ago'), status: st.backup.severity, verdict: st.backup.severity === 'ok' ? 'Backups are running and finishing.' : st.backup.neverOk ? 'No successful database backup was found: verify and back up now.' : st.backup.lastOkHoursAgo > 72 ? 'Last successful database backup was ' + rnd(st.backup.lastOkHoursAgo / 24, 0) + ' days ago: verify and back up now.' : st.backup.failed24 + ' RMAN job(s) failed in the last 24 h: check the RMAN log.' });

  // ───── resilience: RAC N+1, DR ─────
  if (mem.n1) { const sev = mem.n1.checks.reduce((a, c) => worst(a, c.severity), 'ok'), bad = mem.n1.checks.filter(c => c.severity !== 'ok');
    add({ group: 'Resilience', item: 'RAC: one node fails (N+1)', now: mem.n1.survivors + ' node(s) left', peak: mem.cluster ? Math.round(mem.cluster.sessionsPeak) + ' sessions, ' + rnd(mem.cluster.cpuBusyCoresPeak, 1) + ' busy cores' : '-', limit: 'each survivor must fit the cluster peak', status: sev, verdict: sev === 'ok' ? 'The remaining node(s) can carry the whole cluster peak.' : 'Cannot carry the peak: ' + bad.map(c => c.what + ' ' + pctS(c.pct)).join(', ') + '.' });
    if (sev !== 'ok') need(sev, 'RAC', 'Add node capacity or limit connections so N-1 nodes can carry the peak', bad.map(c => c.what + ' ' + c.value + ' ' + c.unit + ' vs ' + c.limit + ' ' + c.unit).join('; '), null); }
  for (const p of (dr.peers || [])) { const bad = p.checks.filter(c => c.severity === 'warning');
    add({ group: 'Resilience', item: 'Standby ' + p.name, now: p.role || '', limit: 'must hold the primary after a switchover', status: p.severity, verdict: p.severity === 'ok' ? 'Standby is large enough for the primary\'s data growth and workload.' : bad.length + ' check(s) fail: ' + bad.map(c => c.what.replace(/\s*\(.*$/, '')).join('; ') + '.' });
    for (const c of bad) if (c.need !== undefined && c.need !== null) need('warning', 'DR', 'Standby ' + p.name + ': ' + c.what.replace(/\s*\(.*$/, '') + ' - has ' + c.have + ' ' + c.unit + ', needs ' + c.need + ' ' + c.unit, 'After a switchover the standby carries the primary\'s data and workload.', null); }
  if (dr.lag && dr.lag.apply) { const a = dr.lag.apply, mx = Math.max(a.maxSec || 0, dr.lag.transport ? dr.lag.transport.maxSec || 0 : 0), sev = mx >= 3600 ? 'critical' : (mx >= 900 || a.p95Sec >= 300) ? 'warning' : 'ok';
    add({ group: 'Resilience', item: 'Data Guard lag', now: Math.round(a.nowSec) + ' s', peak: 'Usual High ' + Math.round(a.p95Sec) + ' s / max ' + Math.round(a.maxSec) + ' s', limit: 'Usual High < 300 s', status: sev, verdict: sev === 'ok' ? 'The standby keeps up with the redo.' : 'The standby falls behind - data loss window is larger than expected.' }); }

  // ───── verdict ─────
  { const bad = (dr.checks || []).filter(x => x.status === 'critical' || x.status === 'warning');
    if (bad.length) add({ group: 'Resilience', item: 'Data Guard health', now: bad.length + ' check(s) not OK', status: bad.some(x => x.status === 'critical') ? 'critical' : 'warning', verdict: bad.sort((a, b) => sevRank[b.status] - sevRank[a.status]).map(x => x.check + ': ' + x.value).join('; ') + '. See the Data Guard / DR tab.' }); }
  const isProtection = x => x.group === 'Resilience' || x.group === 'Backup & protection';
  const sevAll = rows.reduce((a, x) => worst(a, x.status), 'ok');
  const insufficient = q.level === 'insufficient' && !rows.length;
  const hot = rows.filter(x => x.status === 'critical' || x.status === 'warning').sort((a, b) => (R[b.status] - R[a.status]) || ((a.runwayDays === null ? 1e9 : a.runwayDays) - (b.runwayDays === null ? 1e9 : b.runwayDays)));
  const firstRun = rows.filter(x => x.runwayDays !== null).sort((a, b) => a.runwayDays - b.runwayDays)[0] || null;
  prov.sort((a, b) => (R[b.severity] - R[a.severity]) || ((a.orderInDays === null ? 1e9 : a.orderInDays) - (b.orderInDays === null ? 1e9 : b.orderInDays)));
  const urgent = prov.filter(p => p.severity !== 'info'), orderBy = urgent.filter(p => p.orderInDays !== null).sort((a, b) => a.orderInDays - b.orderInDays)[0] || null;
  let status = insufficient ? 'info' : sevAll, headline;
  if (insufficient) headline = 'Not enough history yet to give a capacity conclusion';
  else if (sevAll === 'critical' || sevAll === 'warning') {
    const capBad = hot.filter(x => !isProtection(x)), prot = hot.filter(isProtection);
    headline = (capBad.length ? 'Capacity needs action: ' + capBad[0].item + ' - ' + capBad[0].verdict : 'Capacity checks are OK') + (prot.length ? (capBad.length ? ' Also: ' : ', but protection needs action: ') + prot.map(x => x.item + ' - ' + x.verdict).join(' | ') : '');
  }
  else if (!(st.data && st.data.growthPerDayGb !== null)) headline = 'Current levels are OK, but there is NOT enough history to forecast ' + H + ' days. Do not read this as a capacity guarantee.';
  else headline = 'Capacity is sufficient for the next ' + H + ' days' + (firstRun ? ' - the first limit that will be reached is ' + firstRun.item + ' in ~' + fmtDays(firstRun.runwayDays) : '');

  // ───── conclusion text (what a senior DBA would write) ─────
  const text = [];
  if (insufficient) text.push('The history does not yet cover enough days (' + q.coveredDays + ' of ' + q.requestedDays + ' requested, ' + q.snapshots + ' snapshots). A forecast needs at least 3 different days; until then only today\'s values can be judged.');
  else {
    text.push('Verdict for the next ' + H + ' days with ' + Math.round(hr * 100) + '% headroom: ' + (sevAll === 'critical' ? 'CRITICAL - ' + hot.filter(x => x.status === 'critical').map(x => x.item).join(', ') + ' needs action now.' : sevAll === 'warning' ? 'WARNING - ' + hot.filter(x => !isProtection(x)).length + ' capacity item(s) and ' + hot.filter(isProtection).length + ' backup / DR item(s) need attention.' : 'OK - every checked resource stays within its limit.'));
    if (r.summary.dataUsedGb !== null) text.push('Storage: the data is ' + fmtGb(r.summary.dataUsedGb) + (r.summary.dataGrowthPerDayGb !== null ? ' and grows ' + fmtGb(r.summary.dataGrowthPerDayGb) + ' per day (' + fmtGb(r.summary.dataGrowthPerMonthGb) + ' per month); in ' + H + ' days it is ~' + fmtGb(st.data && st.data.projectedHorizonGb) + ', provision ' + fmtGb(r.summary.dataRecommendedGb) + ' with headroom.' : ' (growth cannot be calculated yet - fewer than 3 days).')
      + (r.summary.firstToFill ? ' The first tablespace to fill is ' + r.summary.firstToFill.tablespace + ' in ~' + fmtDays(r.summary.firstToFill.days) + '.' : ''));
    const ag = st.asm.filter(g => g.growthPerDayGb !== null && g.growthPerDayGb > 0 && g.usableGb !== null);
    if (ag.length) text.push('Database growth vs space: ' + ag.map(g => (g.datafilesGb !== null ? 'disk group ' + g.name + ' holds ' + fmtGb(g.datafilesGb) + ' of datafiles and grows ' : 'disk group ' + g.name + ' grows ') + fmtGb(g.growthPerDayGb * 30) + ' per month; ' + fmtGb(g.usableGb) + ' usable free lasts ~' + fmtDays(g.daysToFull) + (g.needGbForHorizon !== null && g.needGbForHorizon > g.usableGb ? ', so about ' + fmtGb(g.needGbForHorizon - g.usableGb) + ' more must be added for ' + H + ' days incl. headroom' : ', which is enough for ' + H + ' days')).join('. ') + '.');
    const stSick = rows.filter(x => x.group === 'Storage' && x.status !== 'ok'); if (stSick.length) text.push('Storage problems: ' + stSick.map(x => x.item + ' (' + x.verdict + ')').join(' '));
    const mmSick = rows.filter(x => (x.group === 'Memory' || x.group === 'CPU & load') && x.status !== 'ok'); text.push(mmSick.length ? 'Memory / CPU: ' + mmSick.map(x => x.item + ' - ' + x.verdict).join(' ') : (ins.length ? 'Memory, sessions and CPU are within their limits at the observed peaks.' : 'No memory / CPU history yet (it appears after capacity snapshots with instance data are saved).'));
    const rsSick = rows.filter(x => x.group === 'Resilience' && x.status !== 'ok'); if (rows.some(x => x.group === 'Resilience')) text.push(rsSick.length ? 'Resilience: ' + rsSick.map(x => x.item + ' - ' + x.verdict).join(' ') : 'Resilience: the RAC survivors / standby can carry the workload and the standby keeps up.');
    if (urgent.length) text.push('What to do first: ' + urgent.slice(0, 3).map((p, i) => (i + 1) + '. ' + p.what).join('; ') + (orderBy ? '. Order / schedule these ' + (orderBy.orderInDays <= 0 ? 'NOW' : 'within ' + fmtDays(orderBy.orderInDays)) + ' (limit date minus a ' + lead + '-day lead time).' : ''));
    const gr = st.data && (st.data.awr || st.data.trend);
    if (gr && gr.confidence === 'low') text.push('Growth confidence is LOW (only ' + (gr.spanDays || gr.days) + ' day(s) of data): treat forecast sizes and dates as estimates and check again after 30 days of history.');
    const bkSick = rows.filter(x => x.group === 'Backup & protection' && x.status !== 'ok'); if (bkSick.length) text.push('Backup: ' + bkSick.map(x => x.verdict).join(' '));
    if (q.level !== 'good') text.push('Confidence: ' + q.level.toUpperCase() + ' - the forecast uses ' + q.coveredDays + ' day(s) of history; read it as a direction until more history is saved.');
  }

  // ───── method with the real numbers ─────
  const steps = [
    { n: 1, title: 'Collect', text: q.snapshots + ' capacity snapshots over ' + q.coveredDays + ' day(s) (' + (q.intervalMin ? 'about every ' + q.intervalMin + ' min' : 'interval unknown') + ') from the History Manager table; no extra query runs on the production database.' },
    { n: 2, title: 'Measure the real limit', text: 'Tablespace limit = MAXSIZE if autoextend is ON, otherwise the allocated size. ASM = usable space after mirroring. FRA = used minus reclaimable. Memory / sessions / processes = the configured parameter.' },
    { n: 3, title: 'Use peaks, not averages', text: 'Memory, sessions, CPU, TEMP, UNDO are judged by the Usual High and the maximum of the snapshots - a database fails at its peak, not at its average.' },
    { n: 4, title: 'Growth rate', text: (st.data && st.data.awr ? 'Total growth = change of used space between the AWR month-end snapshots (' + st.data.awr.firstMonth + ' to ' + st.data.awr.lastMonth + ', ' + st.data.awr.spanDays + ' days), because that is a longer period than the saved snapshots.' : 'Per day = a robust trend of the saved snapshots (Theil-Sen, least squares, recent part, chosen by how much history there is); one single big jump (bulk load) is not extrapolated.') + (st.data && st.data.growthPerDayGb !== null ? ' Result here: data grows ' + fmtGb(st.data.growthPerDayGb) + '/day.' : ' Not available yet: needs 3 different days.') },
    { n: 5, title: 'Forecast', text: 'Value in ' + H + ' days = current + growth per day x ' + H + '. Runway = days until the limit is reached at that growth.' + (st.data && st.data.growthPerDayGb !== null && st.data.projectedHorizonGb !== null ? ' This run: ' + fmtGb(st.data.usedGb) + ' + ' + rnd(st.data.growthPerDayGb, 3) + ' GB x ' + H + ' = ' + fmtGb(st.data.projectedHorizonGb) + ' (small differences are rounding).' : '') },
    { n: 6, title: 'Headroom', text: 'Recommended size = forecast x ' + (1 + hr).toFixed(2) + ' (' + Math.round(hr * 100) + '% free space for spikes, month-end loads, rebuilds and estimation error).' + (st.data && st.data.recommendedGb !== null && st.data.projectedHorizonGb !== null ? ' This run: ' + fmtGb(st.data.projectedHorizonGb) + ' x ' + (1 + hr).toFixed(2) + ' = ' + fmtGb(st.data.recommendedGb) + '.' : '') },
    { n: 7, title: 'Order-by date', text: 'Order / schedule date = date the limit is reached minus ' + lead + ' days lead time (purchase, approval, change window). If that date is already past, it is urgent.' },
    { n: 8, title: 'Resilience', text: (mem.n1 ? 'RAC: the cluster peak must fit on the surviving nodes (N+1). ' : '') + (dr.configured ? 'Data Guard: the standby must hold the primary\'s data, FRA, SGA and RAM so a switchover works, and lag must stay low.' : 'No Data Guard configuration found in the history.') },
    { n: 9, title: 'Verdict', text: 'Tablespace: warning at 85%, critical at 95% of the limit. ASM / FRA: 80% / 90%. Any of these also: warning if full within 90 days, critical within 30. TEMP: 80% / 95%. Sessions, processes, PGA: 75% / 90%. CPU: 70% / 85% (Usual High). Host RAM used by Oracle: 80% / 90%. The overall verdict is the worst single item.' },
    { n: 10, title: 'Backup and DR rules', text: 'RMAN: warning if a job failed in 24 h or the last successful full / incremental is older than 72 h; critical if older than 7 days or none found. Data Guard: critical for a missing or failing standby destination or if not in ARCHIVELOG mode. Data Guard checks use the latest saved snapshot.' },
    { n: 11, title: 'Not checked by this report', text: 'Whether backups can really be restored, backups taken by tools outside RMAN, a switchover test, rated storage IOPS / MB/s, and the history of free disk space (it is read live over SSH).' }];
  const timeline = { now: prov.filter(p => p.severity !== 'info' && p.orderInDays !== null && p.orderInDays <= 0), d30: prov.filter(p => p.severity !== 'info' && p.orderInDays > 0 && p.orderInDays <= 30), d90: prov.filter(p => p.severity !== 'info' && p.orderInDays > 30 && p.orderInDays <= 90), later: prov.filter(p => p.severity !== 'info' && (p.orderInDays > 90 || p.orderInDays === null)) };
  return { status, headline, text, scorecard: rows, provision: prov, timeline, steps, leadDays: lead, firstLimit: firstRun ? { item: firstRun.item, runwayDays: firstRun.runwayDays } : null, orderBy: orderBy ? { what: orderBy.what, inDays: orderBy.orderInDays, ts: orderBy.orderByTs } : null };
}

function parseParams(q) {
  const days = Math.max(1, Math.min(365, Math.round(+q.days || 30)));
  const horizon = Math.max(7, Math.min(730, Math.round(+q.horizon || 90)));
  const headroom = q.headroom === undefined || q.headroom === '' ? 30 : Math.max(0, Math.min(200, +q.headroom));
  return { days, horizon, headroom: isFinite(headroom) ? headroom : 30 };
}
// one sample per bucket per panel: at most ~720 samples per panel however long the period is
const bucketMs = days => Math.max(3600000, Math.ceil(days * DAY / 720));

module.exports = { analyze, parseParams, bucketMs, PANELS, SNAP_PANEL, _t: { trend, theilSen, ols, daily, stats, parseLag, pct, median } };