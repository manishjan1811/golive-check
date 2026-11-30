// Headers grade (A+ to F), shown next to the launch score. Our own weights. The shape follows
// MDN HTTP Observatory (idea only): start at 100, take points off, add bonus points only when
// the result is already 90 or more, and use 5-point grade steps.

// [check id, test(result), points, note]
const RULES = [
  ['https.enabled', (r) => r.status === 'fail', -20, 'the page opens over plain http://'],
  ['https.redirect', (r) => r.status === 'fail', -10, 'http:// does not move to https://'],
  ['security.hsts', (r) => r.status === 'fail', -20, 'HSTS is missing or too short'],
  ['security.csp', (r) => r.status === 'fail' && r.level === 'medium', -25, 'no Content-Security-Policy'],
  ['security.csp', (r) => r.status === 'fail' && r.level === 'low', -10, 'the CSP has gaps'],
  ['security.frames', (r) => r.status === 'fail', -20, 'no clickjacking protection'],
  ['security.nosniff', (r) => r.status === 'fail', -5, 'no X-Content-Type-Options'],
  ['security.referrer', (r) => r.status === 'fail', -5, 'an unsafe or broken Referrer-Policy'],
  ['security.cookies', (r) => r.status === 'fail' && r.level !== 'low', -20, 'login cookies without safe settings'],
  ['security.cookies', (r) => r.status === 'fail' && r.level === 'low', -5, 'cookies without SameSite or similar'],
  ['security.cors', (r) => r.status === 'fail' && r.level === 'high', -50, 'any site can read pages with the visitor\'s login (CORS)'],
  ['security.cors', (r) => r.status === 'fail' && r.level !== 'high', -5, 'the server copies back any Origin'],
  ['security.basic-auth', (r) => r.status === 'fail', -20, 'a password prompt on plain http://'],
  ['security.debug-headers', (r) => r.status === 'fail', -10, 'debug headers are sent'],
  ['security.versions', (r) => r.status === 'fail', -5, 'headers show software versions'],
  ['code.third-party', (r) => r.status === 'fail' && r.level === 'critical', -20, 'a script from a hijacked CDN'],
  ['code.third-party', (r) => r.status === 'fail' && r.level !== 'critical', -5, 'CDN scripts without an integrity check'],
];
const BONUS = [
  ['security.csp', (r) => r.status === 'pass', 5, 'a strong CSP'],
  ['security.referrer', (r) => r.status === 'pass', 3, 'a safe Referrer-Policy is set'],
  ['security.permissions', (r) => r.status === 'pass', 2, 'Permissions-Policy is set'],
];
export const GRADES = [[100, 'A+'], [90, 'A'], [85, 'A-'], [80, 'B+'], [70, 'B'], [65, 'B-'], [60, 'C+'], [50, 'C'], [45, 'C-'], [40, 'D+'], [30, 'D'], [25, 'D-'], [0, 'F']];

/** The grade for a list of results, or null when the security checks did not run. */
export function headersGrade(results) {
  const byId = new Map(results.map((r) => [r.id, r]));
  if (![...byId.keys()].some((id) => id.startsWith('security.'))) return null;
  let score = 100;
  const notes = [];
  for (const [id, test, points, note] of RULES) {
    const r = byId.get(id);
    if (r && test(r)) {
      score += points;
      notes.push(`${points} ${note}`);
    }
  }
  if (score >= 90) {
    for (const [id, test, points, note] of BONUS) {
      const r = byId.get(id);
      if (r && test(r)) {
        score += points;
        notes.push(`+${points} ${note}`);
      }
    }
  }
  score = Math.max(0, Math.min(score, 120));
  return { grade: GRADES.find(([min]) => score >= min)[1], score, notes };
}
