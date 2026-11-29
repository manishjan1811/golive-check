import { parseHTML, tagsNamed } from '../html.js';
import { plural, resolveUrl, sameSite } from '../util.js';

export const group = { id: 'privacy', name: 'Privacy & consent' };

export const TRACKERS = [
  ['Google Analytics / Tag Manager', /googletagmanager\.com|google-analytics\.com|gtag\(\s*['"]config['"]/],
  ['Meta (Facebook) Pixel', /connect\.facebook\.net|fbq\(\s*['"]init['"]/],
  ['Microsoft Clarity', /clarity\.ms\/tag/],
  ['Hotjar', /static\.hotjar\.com/],
  ['LinkedIn Insight Tag', /snap\.licdn\.com/],
  ['TikTok Pixel', /analytics\.tiktok\.com/],
  ['X (Twitter) Pixel', /static\.ads-twitter\.com/],
  ['Yandex Metrica', /mc\.yandex\.(ru|com)/],
  ['Mixpanel', /cdn\.mxpnl\.com|mixpanel\.init\(/],
  ['Segment', /cdn\.segment\.com/],
  ['Google Ads', /googleadservices\.com|googlesyndication\.com/],
  ['HubSpot', /js\.hs-scripts\.com|js\.hs-analytics\.net/],
  ['Pinterest Tag', /s\.pinimg\.com\/ct\/core\.js/],
  ['Snap Pixel', /sc-static\.net\/scevent/],
];

export const CONSENT_TOOLS = [
  ['Cookiebot', /consent\.cookiebot\.com/],
  ['OneTrust', /cdn\.cookielaw\.org|otSDKStub/],
  ['CookieYes', /cdn-cookieyes\.com/],
  ['Osano', /cmp\.osano\.com/],
  ['Termly', /app\.termly\.io/],
  ['iubenda', /iubenda\.com/],
  ['Didomi', /sdk\.privacy-center\.org/],
  ['Usercentrics', /usercentrics\.eu/],
  ['Complianz', /complianz/i],
  ['CookieConsent', /cookieconsent(\.min)?\.js|vanilla-cookieconsent/i],
  ['Klaro', /klaro(\.min)?\.js/i],
  ['Cookie Notice', /cookie-notice|cookie-law-info/i],
  ['Google Consent Mode', /gtag\(\s*['"]consent['"]\s*,\s*['"]default['"][\s\S]{0,400}denied/],
];

const PERSONAL_INPUT = /^(email|tel|password)$/i;
const PERSONAL_NAME = /name|phone|mobile|email|address|pincode|zip|aadhaar|pan|dob|birth/i;

export async function run(ctx, add) {
  const { doc, client } = ctx;
  const html = doc.html;

  // Forms that collect personal data
  const inputs = tagsNamed(doc, 'input').filter((t) => PERSONAL_INPUT.test(t.attrs.type || '') || PERSONAL_NAME.test(`${t.attrs.name || ''} ${t.attrs.id || ''} ${t.attrs.autocomplete || ''}`));
  const collects = inputs.length > 0;

  // Trackers and consent tools
  const trackers = TRACKERS.filter(([, re]) => re.test(html)).map(([n]) => n);
  const consent = CONSENT_TOOLS.filter(([, re]) => re.test(html)).map(([n]) => n);

  // 1. Privacy policy link
  const anchors = tagsNamed(doc, 'a');
  const policyLink = anchors.find((a) => /privacy|gopniyata|data-protection/i.test(a.attrs.href || ''));
  const level = collects || trackers.length ? 'high' : 'low';
  add({
    id: 'privacy.policy',
    title: 'Privacy policy link',
    level,
    status: policyLink ? 'pass' : 'fail',
    summary: policyLink ? `Linked: ${policyLink.attrs.href}` : `No privacy policy link on the home page${collects ? ', but the page collects personal data' : ''}`,
    why: 'People must be able to read what data you collect and why. India\'s DPDP Act, the GDPR and app stores all expect a clear privacy notice.',
    fix: 'Publish a privacy policy page and link it in the footer of every page.',
  });

  // 2. Trackers before consent
  add({
    id: 'privacy.consent',
    title: 'Consent before tracking',
    level: 'medium',
    status: trackers.length && !consent.length ? 'fail' : 'pass',
    summary: !trackers.length
      ? 'No known trackers on the home page'
      : consent.length
        ? `Consent tool found (${consent.join(', ')}). Make sure ${trackers.join(', ')} wait for the visitor's choice.`
        : `${trackers.join(', ')} ${trackers.length === 1 ? 'starts' : 'start'} before the visitor agrees`,
    evidence: trackers.length ? [`Trackers: ${trackers.join(', ')}`, `Consent tool: ${consent.join(', ') || 'none found'}`] : [],
    why: 'Under India\'s DPDP Act (and the GDPR for European visitors), tracking personal data needs clear consent first.',
    fix: 'Add a consent banner (for example CookieYes, Cookiebot or Google Consent Mode set to "denied" by default) and load trackers only after the visitor says yes.',
  });

  // 3. DPDP notice basics on the privacy page
  const policyUrl = policyLink ? resolveUrl(policyLink.attrs.href, ctx.page.url) : null;
  if (!policyUrl || !sameSite(policyUrl, ctx.host)) {
    add({
      id: 'privacy.dpdp',
      title: 'Privacy notice basics (India DPDP)',
      level: 'medium',
      status: 'skip',
      summary: policyUrl ? 'The privacy policy is on another website, so it was not read' : 'Skipped: no privacy policy page to read',
    });
  } else {
    const r = await client.follow(policyUrl, { maxBytes: 2_000_000, headers: { accept: 'text/html' } });
    const text = r.final.status === 200 ? parseHTML(r.final.text).text : '';
    if (text.length < 400) {
      add({
        id: 'privacy.dpdp',
        title: 'Privacy notice basics (India DPDP)',
        level: 'medium',
        status: 'skip',
        summary: r.final.status === 200 ? 'The privacy page is built by JavaScript or very short, so check it by hand' : `The privacy page answered ${r.final.status || r.final.error}`,
      });
    } else {
      const has = {
        'how to withdraw consent': /withdraw[\s\S]{0,80}consent|consent[\s\S]{0,80}withdraw/i.test(text),
        'who to contact about personal data (an email, or a Data Protection / Grievance Officer)': /[\w.+-]+@[\w-]+\.[\w.]+|grievance|data protection officer|\bDPO\b/i.test(text),
        'how to complain to the Data Protection Board of India': /Data Protection Board/i.test(text),
      };
      const missing = Object.entries(has).filter(([, v]) => !v).map(([k]) => k);
      add({
        id: 'privacy.dpdp',
        title: 'Privacy notice basics (India DPDP)',
        level: 'medium',
        status: missing.length ? 'fail' : 'pass',
        summary: missing.length ? `The privacy page does not say ${missing.length === 1 ? 'one thing' : `${missing.length} things`} the DPDP rules ask for` : 'Covers consent withdrawal, a contact person and the Data Protection Board',
        evidence: missing.map((m) => `Missing: ${m}`),
        why: 'India\'s DPDP Act and Rules (the notice and consent duties apply from May 2027) ask for these in the privacy notice. This is a hint list, not legal advice.',
        fix: 'Add a short section for each missing item, in plain language. Ask a lawyer to review the final policy.',
      });
    }
  }

  // 4. YouTube embeds
  const yt = tagsNamed(doc, 'iframe').filter((t) => /youtube\.com\/embed\//i.test(t.attrs.src || ''));
  add({
    id: 'privacy.youtube',
    title: 'Video embeds',
    level: 'low',
    status: yt.length ? 'fail' : 'pass',
    summary: yt.length ? `${plural(yt.length, 'YouTube video')} set tracking cookies as soon as the page opens` : 'No tracking video embeds',
    why: 'Normal YouTube embeds set tracking cookies even if the visitor never presses play.',
    fix: 'Change youtube.com/embed/ to youtube-nocookie.com/embed/ in the iframe address.',
  });

  if (collects) {
    add({
      id: 'privacy.forms',
      title: 'Forms with personal data',
      status: 'info',
      summary: `This page asks for personal data (${[...new Set(inputs.map((t) => t.attrs.type === 'password' ? 'password' : t.attrs.type || t.attrs.name))].slice(0, 5).join(', ')}). Collect only what you need, and say why in the privacy policy.`,
    });
  }
}
