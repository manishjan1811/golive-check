// Compare two reports: what was fixed, what is new, what is still open.
import { BUCKET } from './util.js';

const isFail = (r) => r && r.status === 'fail';

/**
 * base = the older report (or the other site), current = this run.
 * A failing check that is gone from the new report counts as fixed only when its group ran again.
 */
export function compareReports(base, current) {
  const before = new Map(base.results.map((r) => [r.id, r]));
  const now = new Map(current.results.map((r) => [r.id, r]));
  const groupsNow = new Set(current.results.map((r) => r.group));
  const fixed = [];
  const still = [];
  for (const r of base.results) {
    if (!isFail(r)) continue;
    const n = now.get(r.id);
    if (isFail(n)) still.push(n);
    else if ((n && n.status === 'pass') || (!n && groupsNow.has(r.group))) fixed.push(r);
  }
  const added = current.results.filter((r) => isFail(r) && !isFail(before.get(r.id)));
  const rank = (r) => ['must', 'should', 'nice'].indexOf(BUCKET[r.level]);
  const sort = (list) => list.sort((a, b) => rank(a) - rank(b));
  return {
    base: { url: base.url, host: hostOf(base.url) || base.host, startedAt: base.startedAt, score: base.score, version: base.version },
    sameSite: originOf(base.url) === originOf(current.url),
    score: { from: base.score, to: current.score },
    fixed: sort(fixed).map(slim),
    added: sort(added).map(slim),
    still: sort(still).map(slim),
  };
}

const originOf = (u) => {
  try {
    return new URL(u).origin;
  } catch {
    return u;
  }
};
const hostOf = (u) => {
  try {
    return new URL(u).host;
  } catch {
    return null;
  }
};

function slim(r) {
  return { id: r.id, title: r.title, level: r.level, summary: r.summary };
}
