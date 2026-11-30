// Checks added while integrating 1.5.0 (research, exposures pack and passive rules together).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CHALLENGE } from '../src/http.js';
import { LEARN } from '../src/scan.js';

test('a normal Cloudflare page is not a firewall challenge', () => {
  // Cloudflare's passive "JS detections" script is on ordinary pages (seen on a real portfolio site).
  const normal = '<html><head><title>Portfolio</title></head><body><h1>Hi</h1><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=a6249d6638faf6d2"></script></body></html>';
  assert.equal(CHALLENGE.test(normal), false);
  // The real interstitial challenge still counts.
  assert.equal(CHALLENGE.test('<title>Just a moment...</title><script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script>'), true);
  assert.equal(CHALLENGE.test('<script>window._cf_chl_opt={cvId:"3"}</script>'), true);
  assert.equal(CHALLENGE.test('<title>Attention Required! | Cloudflare</title>'), true);
});

test('findings without their own page link to the matching vapt-notes page', () => {
  const page = (id) => (LEARN.find(([re]) => re.test(id)) || [])[1];
  assert.match(page('security.hsts'), /web\/security-headers\.html$/);
  assert.match(page('security.csp'), /web\/security-headers\.html$/);
  assert.match(page('api.cors'), /web\/cors\.html$/);
  assert.match(page('files.listing'), /web\/information-disclosure\.html$/);
  assert.match(page('domain.takeover'), /cloud\/subdomain-takeover\.html$/);
  assert.equal(page('seo.title'), undefined);
});
