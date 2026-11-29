// How complete was this check? Firewalls, rate limits and timeouts can hide problems,
// so the report says when they got in the way instead of quietly showing fewer issues.
import { plural } from '../util.js';
import { CHALLENGE } from '../http.js';

export const group = { id: 'quality', name: 'How complete this check is' };

export async function run(ctx, add) {
  const s = ctx.client.stats;
  const notes = [];
  if (CHALLENGE.test(ctx.page.text)) notes.push('The home page itself is a firewall or bot check, so most checks saw that page instead of your site');
  if (s.challenged) notes.push(`A firewall or bot check (Cloudflare, Akamai, Imperva, Sucuri or AWS WAF) answered ${plural(s.challenged, 'request')}`);
  if (s.rateLimited) notes.push(`The site said "too many requests" ${plural(s.rateLimited, 'time')}${s.retried ? `; GoLive Check slowed down and retried ${plural(s.retried, 'request')}` : ''}`);
  if (s.timeouts) notes.push(`${plural(s.timeouts, 'request')} timed out (raise --timeout for a slow site)`);
  if (s.forbidden > 20) notes.push(`${s.forbidden} requests were refused with 403 (normal for blocked files, but many may mean a firewall)`);
  const partial = s.challenged > 0 || CHALLENGE.test(ctx.page.text) || s.timeouts > 5;
  add({
    id: 'quality.blocked',
    title: 'Nothing got in the way',
    status: 'info',
    summary: notes.length
      ? `${partial ? 'Some results may be missing: ' : ''}${notes[0]}`
      : `${plural(ctx.client.count, 'request')}: no firewall, rate limit or timeout got in the way`,
    evidence: notes.slice(1),
    fix: partial ? 'Allow your own IP address in the firewall for a few minutes, or run the check from a network the site trusts, then check again.' : '',
  });
}
