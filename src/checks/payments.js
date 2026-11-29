// Things a shop (or any site that takes money) must get right before launch.
import { parseHTML, tagsNamed } from '../html.js';
import { mask, resolveUrl, sameSite } from '../util.js';
import { collect } from './code.js';

export const group = { id: 'payments', name: 'Payments & policies' };

export const TEST_MODE = [
  ['Stripe test key', /\b(pk_test_[0-9a-zA-Z]{20,})/g],
  ['Razorpay test key', /\b(rzp_test_[0-9a-zA-Z]{10,})/g],
  ['PayPal sandbox', /(https:\/\/(?:www\.)?sandbox\.paypal\.com[^\s"'`)]*)/g],
  ['Cashfree sandbox', /(https:\/\/sandbox\.cashfree\.com[^\s"'`)]*)/g],
  ['PhonePe test server', /(https:\/\/api-preprod\.phonepe\.com[^\s"'`)]*)/g],
  ['Paytm test server', /(https:\/\/securegw-stage\.paytm\.in[^\s"'`)]*)/g],
  ['PayU test server', /(https:\/\/test\.payu\.in[^\s"'`)]*)/g],
  ['Braintree sandbox key', /\b(sandbox_[a-z0-9]{8}_[a-z0-9]{16})\b/g],
];

const STAGING_HOST = /(^|\.)(staging|stage|dev|test|preview|uat|sandbox)\.|\.vercel\.app$|\.netlify\.app$|\.pages\.dev$/i;

// [what, href/text pattern]
const POLICIES = {
  contact: ['Contact page or contact details', /contact|support|help|reach-us|get-in-touch|^mailto:|^tel:|wa\.me\//i],
  terms: ['Terms and conditions', /terms|conditions|\btos\b|terms-of-service|terms-of-use/i],
  refund: ['Refund / return / cancellation policy', /refund|return|cancellation|cancel/i],
  shipping: ['Shipping / delivery policy', /shipping|delivery/i],
};

function linksMatching(doc, re) {
  return tagsNamed(doc, 'a').filter((a) => re.test(a.attrs.href || '') || re.test(a.attrs.title || '') || re.test(a.attrs['aria-label'] || ''));
}

/** Text of each <a> element, so "Refund Policy" in the link text also counts. */
function anchorTexts(html) {
  return [...html.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)].map((m) => m[2].replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim());
}

export async function run(ctx, add) {
  const { files } = await collect(ctx);
  const site = ctx.site;
  const sources = [{ label: 'the HTML page', text: ctx.page.text }, ...files.map((f) => ({ label: new URL(f.url).pathname, text: f.text }))];

  // 1. Test payment keys on the live site
  const hits = [];
  for (const s of sources) {
    for (const [name, re] of TEST_MODE) {
      for (const m of s.text.matchAll(re)) {
        const v = m[1];
        if (!hits.some((h) => h.value === v)) hits.push({ name, value: v, where: s.label });
      }
    }
  }
  const staging = ctx.local || STAGING_HOST.test(ctx.host);
  add({
    id: 'payments.test-mode',
    title: 'Live payment mode',
    level: 'high',
    status: !hits.length ? 'pass' : staging ? 'info' : 'fail',
    summary: !hits.length
      ? site.payments.length
        ? `${site.payments.join(', ')} found, with no test keys or sandbox addresses`
        : 'No payment test keys or sandbox addresses found'
      : staging
        ? `Test payment mode is on (${[...new Set(hits.map((h) => h.name))].join(', ')}). Fine for staging, switch it before launch`
        : `The site still uses TEST payment keys (${[...new Set(hits.map((h) => h.name))].join(', ')}), so real customers cannot pay`,
    evidence: hits.slice(0, 5).map((h) => `${h.name}: ${/^https?:/.test(h.value) ? h.value.slice(0, 60) : mask(h.value)} in ${h.where}`),
    why: 'With test keys, the payment screen opens but no real money is collected. Orders look paid and are not.',
    fix: 'Switch the payment gateway to live mode and use the live key (pk_live_ / rzp_live_) in your production settings, then do one small real payment.',
  });

  // 2. Policy pages
  const needs =
    site.category === 'ecommerce' ? ['contact', 'terms', 'refund', 'shipping'] : site.login ? ['contact', 'terms'] : ['contact'];
  const texts = anchorTexts(ctx.doc.html);
  const missing = needs.filter((k) => {
    const re = POLICIES[k][1];
    return !linksMatching(ctx.doc, re).length && !texts.some((t) => re.test(t));
  });
  const level = site.category === 'ecommerce' ? 'medium' : 'low';
  add({
    id: 'payments.policies',
    title: site.category === 'ecommerce' ? 'Shop policy pages' : 'Contact and terms',
    level,
    status: missing.length ? 'fail' : 'pass',
    summary: missing.length
      ? `Not linked from the home page: ${missing.map((k) => POLICIES[k][0].toLowerCase()).join(', ')}`
      : `Linked: ${needs.map((k) => POLICIES[k][0].toLowerCase()).join(', ')}`,
    why:
      site.category === 'ecommerce'
        ? 'Customers look for these before they pay, and payment gateways like Razorpay, Stripe and PayU ask for them before they activate your account.'
        : 'Visitors need a way to reach you, and anyone who signs up needs to see your terms.',
    fix: 'Create the missing pages and link them in the footer of every page.',
  });

  if (site.category !== 'ecommerce') return;

  // 3. Product details for Google (structured data on a product page)
  const productLink = tagsNamed(ctx.doc, 'a')
    .map((a) => resolveUrl(a.attrs.href || '', ctx.page.url))
    .find((u) => u && sameSite(u, ctx.host) && /\/(product|products|item|p)\/[^/?#]+/i.test(new URL(u).pathname));
  let html = ctx.page.text;
  let where = 'the home page';
  if (productLink) {
    const r = await ctx.client.follow(productLink, { maxBytes: 2_000_000, headers: { accept: 'text/html' } });
    if (r.final.status === 200) {
      html = r.final.text;
      where = new URL(productLink).pathname;
    }
  }
  const blocks = parseHTML(html).scripts.filter((s) => /ld\+json/i.test(s.attrs.type || '')).map((s) => s.content);
  const product = blocks.some((b) => /"@type"\s*:\s*\[?\s*"Product"/.test(b));
  const offer = blocks.some((b) => /"(?:price|lowPrice)"\s*:/.test(b) && /"priceCurrency"\s*:/.test(b));
  add({
    id: 'payments.product-schema',
    title: 'Product details for Google',
    level: 'low',
    status: product && offer ? 'pass' : 'fail',
    summary: product && offer
      ? `Product structured data with price found on ${where}`
      : product
        ? `Product structured data on ${where} has no price and currency`
        : `No Product structured data on ${where}${productLink ? '' : ' (no product page link found)'}`,
    why: 'With Product data (name, price, stock, rating), Google can show your price and stars right in the search results.',
    fix: 'WooCommerce and Shopify add it with most themes, or with an SEO plugin. Check a product page with Google\'s Rich Results Test.',
  });

  if (site.payments.length) {
    add({
      id: 'payments.gateways',
      title: 'Payment gateways',
      status: 'info',
      summary: `Found: ${site.payments.join(', ')}. Do one real payment and one refund before launch.`,
    });
  }
  if (!ctx.https && !ctx.local) {
    add({
      id: 'payments.https',
      title: 'Checkout over HTTPS',
      level: 'critical',
      status: 'fail',
      summary: `This shop opened over plain http://, so card and address details are not protected`,
      fix: 'Turn on HTTPS before taking any orders.',
    });
  }
}
