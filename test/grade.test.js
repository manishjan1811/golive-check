// Headers grade (A+ to F) next to the launch score.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { headersGrade } from '../src/grade.js';
import { startDemo } from '../demo/server.js';
import { scan } from '../src/scan.js';
import { renderHtml } from '../src/report/html.js';

const r = (id, status, level = 'low') => ({ id, status, level });

test('points off, bonus only from 90 up, 5-point steps', () => {
  const clean = [r('security.hsts', 'pass'), r('security.csp', 'pass', 'medium'), r('security.frames', 'pass'), r('security.referrer', 'pass'), r('security.permissions', 'pass')];
  assert.deepEqual(headersGrade(clean), { grade: 'A+', score: 110, notes: ['+5 a strong CSP', '+3 a safe Referrer-Policy is set', '+2 Permissions-Policy is set'] });
  const noCsp = [r('security.csp', 'fail', 'medium'), r('security.referrer', 'pass'), r('security.permissions', 'pass')];
  assert.deepEqual(headersGrade(noCsp), { grade: 'B', score: 75, notes: ['-25 no Content-Security-Policy'] }, 'no bonus below 90');
  const bad = [r('security.hsts', 'fail', 'medium'), r('security.csp', 'fail', 'medium'), r('security.frames', 'fail', 'medium'), r('security.cors', 'fail', 'high')];
  assert.equal(headersGrade(bad).grade, 'F');
  assert.equal(headersGrade(bad).score, 0, 'never below 0');
  assert.equal(headersGrade([r('seo.title', 'fail')]), null, 'no grade when the security checks did not run');
  assert.equal(headersGrade([r('security.csp', 'fail', 'low'), r('security.nosniff', 'fail')]).grade, 'A-', '85 is A-');
});

test('on the demo sites, and in the HTML report and JSON', async () => {
  const good = await startDemo('good');
  const bad = await startDemo('bad');
  try {
    const g = await scan(good.url, { timeout: 5, pages: 0 });
    const b = await scan(bad.url, { timeout: 5, pages: 0 });
    assert.equal(g.headersGrade.grade, 'A+');
    assert.equal(b.headersGrade.grade, 'F');
    assert.match(renderHtml(g), /<span class="gl">A\+<\/span><span class="gt">Headers grade<\/span>/);
    assert.ok(JSON.parse(JSON.stringify(b)).headersGrade.notes.some((n) => n.startsWith('-25 no Content-Security-Policy')));
  } finally {
    await good.close();
    await bad.close();
  }
});
