// Works out what kind of site this is, so each group can run the checks that matter for it.
import { meta, tagsNamed } from './html.js';

export const PAYMENT_SDKS = [
  ['Razorpay', /checkout\.razorpay\.com|rzp_(?:live|test)_/],
  ['Stripe', /js\.stripe\.com|\bpk_(?:live|test)_/],
  ['PayPal', /paypal\.com\/sdk\/js|paypalobjects\.com/],
  ['Cashfree', /sdk\.cashfree\.com|cashfree\.com\/js/],
  ['PhonePe', /mercury\.phonepe\.com|api(?:-preprod)?\.phonepe\.com/],
  ['Paytm', /securegw(?:-stage)?\.paytm\.in/],
  ['PayU', /secure\.payu\.in|jssdk\.payu\.in/],
  ['Instamojo', /instamojo\.com/],
];

const SPA = new Set(['Vite', 'Angular', 'Next.js', 'Nuxt', 'SvelteKit']);

export const CATEGORY_NAME = {
  ecommerce: 'Online shop',
  cms: 'CMS website',
  webapp: 'Web app',
  website: 'Website',
};

/**
 * Returns { category, cms, shop, framework, backend, payments, login, label }.
 * `texts` is the page HTML plus the site's own JavaScript.
 */
export function detectSite({ page, doc, found }, texts = []) {
  const h = page.headers || {};
  const html = doc.html;
  const all = [html, ...texts].join('\n');
  const gen = meta(doc, 'generator') || '';
  const has = (re) => re.test(html);

  let cms = null;
  if (/WordPress/i.test(gen) || has(/\/wp-content\/|\/wp-includes\//) || has(/rel=["']https:\/\/api\.w\.org\/["']/)) cms = 'WordPress';
  else if (/Joomla/i.test(gen) || has(/\/media\/(?:jui|system)\/js\//)) cms = 'Joomla';
  else if (/Drupal/i.test(gen) || h['x-drupal-cache'] || /drupal/i.test(h['x-generator'] || '') || has(/\/sites\/default\/files\//)) cms = 'Drupal';
  else if (/Ghost/i.test(gen)) cms = 'Ghost';
  else if (h['x-wix-request-id'] || has(/static\.wixstatic\.com/)) cms = 'Wix';
  else if (has(/static1\.squarespace\.com/)) cms = 'Squarespace';
  else if (has(/data-wf-site=|website-files\.com/)) cms = 'Webflow';

  let shop = null;
  if (h['x-shopid'] || /shopify/i.test(h['powered-by'] || '') || has(/cdn\.shopify\.com|Shopify\.theme/)) shop = 'Shopify';
  else if (has(/woocommerce/i)) shop = 'WooCommerce';
  else if (has(/Mage\.Cookies|data-mage-init|\/static\/version\d+\/frontend\//)) shop = 'Magento';
  else if (has(/cdn11\.bigcommerce\.com/)) shop = 'BigCommerce';

  let framework = null;
  if (has(/\/_next\/|__NEXT_DATA__|self\.__next_f/)) framework = 'Next.js';
  else if (has(/\/_nuxt\/|__NUXT__/)) framework = 'Nuxt';
  else if (has(/___gatsby/)) framework = 'Gatsby';
  else if (has(/astro-island|\/_astro\//) || /Astro/i.test(gen)) framework = 'Astro';
  else if (has(/__sveltekit|\/_app\/immutable\//)) framework = 'SvelteKit';
  else if (has(/ng-version=/)) framework = 'Angular';
  else if (/Hugo/i.test(gen)) framework = 'Hugo';
  else if (/Jekyll/i.test(gen)) framework = 'Jekyll';
  else if (has(/<script[^>]+type=["']module["'][^>]*src=["'][^"']*\/assets\/index-[\w-]+\.js/)) framework = 'Vite';

  const backend = found?.supabase?.urls?.size ? 'Supabase' : found?.firebase?.used ? 'Firebase' : null;
  const payments = PAYMENT_SDKS.filter(([, re]) => re.test(all)).map(([n]) => n);

  const hrefs = tagsNamed(doc, 'a').map((a) => (a.attrs.href || '').toLowerCase());
  const cart = hrefs.some((x) => /\/(cart|checkout|basket)(\/|$|\?)/.test(x)) || /add[ -]to[ -](cart|bag)/i.test(doc.text);
  const product = /"@type"\s*:\s*"Product"/.test(html);
  const login =
    tagsNamed(doc, 'input').some((t) => (t.attrs.type || '').toLowerCase() === 'password') ||
    hrefs.some((x) => /\/(login|signin|sign-in|signup|sign-up|register|dashboard)(\/|$|\?)/.test(x));

  let category = 'website';
  if (shop || cart || product || payments.length) category = 'ecommerce';
  else if (cms) category = 'cms';
  else if (backend || login || SPA.has(framework)) category = 'webapp';

  const parts = [cms, shop, framework, backend].filter(Boolean);
  return {
    category,
    cms,
    shop,
    framework,
    backend,
    payments,
    login,
    label: `${CATEGORY_NAME[category]}${parts.length ? ` · ${parts.join(' + ')}` : ''}`,
  };
}
