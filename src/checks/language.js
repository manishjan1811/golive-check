import { htmlTag, links, meta } from '../html.js';

export const group = { id: 'language', name: 'Language & RTL' };

export const RTL_LANGS = new Set(['ar', 'he', 'iw', 'fa', 'ur', 'ps', 'sd', 'ug', 'yi', 'dv', 'ckb', 'syr']);

const SCRIPTS = [
  ['Arabic', /[؀-ۿݐ-ݿࢠ-ࣿﭐ-﷿ﹰ-﻿]/gu],
  ['Hebrew', /[֐-׿יִ-ﭏ]/gu],
  ['Devanagari', /[ऀ-ॿ]/gu],
  ['Bengali', /[ঀ-৿]/gu],
  ['Gurmukhi', /[਀-੿]/gu],
  ['Gujarati', /[઀-૿]/gu],
  ['Tamil', /[஀-௿]/gu],
  ['Telugu', /[ఀ-౿]/gu],
  ['Kannada', /[ಀ-೿]/gu],
  ['Malayalam', /[ഀ-ൿ]/gu],
  ['Cyrillic', /[Ѐ-ӿ]/gu],
  ['Latin', /[A-Za-zÀ-ɏ]/gu],
];

const EXPECTED_SCRIPT = {
  ar: 'Arabic', fa: 'Arabic', ur: 'Arabic', ps: 'Arabic', sd: 'Arabic', ug: 'Arabic', ckb: 'Arabic',
  he: 'Hebrew', iw: 'Hebrew', yi: 'Hebrew',
  hi: 'Devanagari', mr: 'Devanagari', ne: 'Devanagari', sa: 'Devanagari',
  bn: 'Bengali', as: 'Bengali', pa: 'Gurmukhi', gu: 'Gujarati', ta: 'Tamil', te: 'Telugu', kn: 'Kannada', ml: 'Malayalam',
  ru: 'Cyrillic', uk: 'Cyrillic', bg: 'Cyrillic', sr: 'Cyrillic',
  en: 'Latin', fr: 'Latin', de: 'Latin', es: 'Latin', pt: 'Latin', it: 'Latin', nl: 'Latin', id: 'Latin', ms: 'Latin', tr: 'Latin', vi: 'Latin', sw: 'Latin',
};

/** Share of letters per writing system in a piece of text. */
export function scriptMix(text) {
  const counts = {};
  let total = 0;
  for (const [name, re] of SCRIPTS) {
    const n = (text.match(re) || []).length;
    counts[name] = n;
    total += n;
  }
  const share = {};
  for (const [k, v] of Object.entries(counts)) share[k] = total ? v / total : 0;
  return { share, total };
}

const LANG_RE = /^[a-z]{2,3}(-[a-z0-9]{2,8})*$/i;

export async function run(ctx, add) {
  const { doc, page } = ctx;
  const html = htmlTag(doc);
  const lang = (html.attrs.lang || html.attrs['xml:lang'] || '').trim();
  const primary = lang.split('-')[0].toLowerCase();
  const script = lang.split('-').slice(1).find((p) => p.length === 4)?.toLowerCase();

  // 1. lang attribute
  add({
    id: 'language.lang',
    title: 'Page language',
    level: 'medium',
    status: lang && LANG_RE.test(lang) ? 'pass' : 'fail',
    summary: !lang ? 'The <html> tag has no lang attribute' : LANG_RE.test(lang) ? `<html lang="${lang}">` : `lang="${lang}" is not a valid language code`,
    why: 'Screen readers use it to pick the right voice, browsers use it to offer translation, and Google uses it for the right country.',
    fix: 'Set it on the html tag, for example <html lang="en">, <html lang="hi"> or <html lang="ar">.',
  });

  // 2. Right-to-left layout
  const body = doc.tags.find((t) => t.name === 'body') || { attrs: {} };
  const dir = (html.attrs.dir || body.attrs.dir || '').toLowerCase();
  const { share, total } = scriptMix(doc.text);
  const rtlShare = (share.Arabic || 0) + (share.Hebrew || 0);
  const rtlLang = RTL_LANGS.has(primary);
  let status = 'skip';
  let level = 'high';
  let summary = 'Not needed: the page is left-to-right';
  if (rtlLang && dir !== 'rtl') {
    status = 'fail';
    summary = `lang="${lang}" is a right-to-left language, but the page has no dir="rtl"`;
  } else if (!rtlLang && total > 50 && rtlShare > 0.3 && dir !== 'rtl') {
    status = 'fail';
    summary = `${Math.round(rtlShare * 100)}% of the text is Arabic or Hebrew script, but the layout is left-to-right`;
  } else if (dir === 'rtl' && !rtlLang && rtlShare < 0.05) {
    status = 'fail';
    level = 'low';
    summary = 'dir="rtl" is set, but the page language and text are left-to-right';
  } else if (dir === 'rtl') {
    status = 'pass';
    summary = 'Right-to-left layout is set (dir="rtl")';
  }
  add({
    id: 'language.rtl',
    title: 'Right-to-left layout (Arabic, Urdu, Hebrew)',
    level,
    status,
    summary,
    why: 'Without dir="rtl", Arabic and Urdu text lines up on the wrong side, and punctuation, numbers and icons appear in the wrong order.',
    fix: 'Use <html lang="ar" dir="rtl"> (or ur, fa, he). In CSS, prefer margin-inline-start / padding-inline-end over left / right so the layout flips by itself.',
  });

  // 3. lang matches the text
  const expected = EXPECTED_SCRIPT[primary];
  const dominant = Object.entries(share).sort((a, b) => b[1] - a[1])[0];
  let mStatus = 'skip';
  let mSummary = 'Not enough text to compare';
  if (lang && expected && total > 80) {
    if (dominant[0] !== expected && dominant[1] > 0.6 && !(script === 'latn' && dominant[0] === 'Latin')) {
      mStatus = 'fail';
      mSummary =
        dominant[0] === 'Latin' && expected === 'Devanagari'
          ? `lang="${lang}", but the text is written in English letters (Hinglish?)`
          : `lang="${lang}", but most of the text is in ${dominant[0]} script`;
    } else {
      mStatus = 'pass';
      mSummary = `The text matches lang="${lang}"`;
    }
  }
  add({
    id: 'language.match',
    title: 'Language code vs text',
    level: 'low',
    status: mStatus,
    summary: mSummary,
    why: 'A wrong language code makes screen readers read with the wrong accent and confuses Google.',
    fix: 'Set lang to the language people read on the page. For Hindi in English letters (Hinglish) use lang="hi-Latn".',
  });

  // 4. Character set
  const metaCharset = doc.tags.find((t) => t.name === 'meta' && t.attrs.charset)?.attrs.charset || (meta(doc, 'content-type') || '').match(/charset=([\w-]+)/i)?.[1];
  const headerCharset = (page.headers['content-type'] || '').match(/charset=([\w-]+)/i)?.[1];
  const cs = (headerCharset || metaCharset || '').toLowerCase();
  add({
    id: 'language.charset',
    title: 'UTF-8 character set',
    level: 'low',
    status: cs === 'utf-8' || cs === 'utf8' ? 'pass' : 'fail',
    summary: cs ? `charset=${cs}` : 'No character set is declared',
    why: 'Without UTF-8, Hindi, Arabic, ₹ signs and emoji can turn into broken symbols.',
    fix: 'Add <meta charset="utf-8"> as the first line inside <head>.',
  });

  // 5. hreflang
  const alts = links(doc, 'alternate').filter((t) => t.attrs.hreflang);
  if (!alts.length) {
    add({ id: 'language.hreflang', title: 'Language versions (hreflang)', level: 'low', status: 'skip', summary: 'Not needed: no other language versions are linked' });
  } else {
    const problems = [];
    for (const a of alts) {
      const code = a.attrs.hreflang;
      if (code !== 'x-default' && !LANG_RE.test(code)) problems.push(`"${code}" is not a valid language code`);
      if (!/^https?:\/\//i.test(a.attrs.href || '')) problems.push(`${code}: "${a.attrs.href}" must be a full https:// address`);
    }
    if (!alts.some((a) => a.attrs.hreflang === 'x-default')) problems.push('No x-default (the version for everyone else)');
    const self = alts.some((a) => {
      try {
        return new URL(a.attrs.href).href.replace(/\/$/, '') === page.url.replace(/\/$/, '');
      } catch {
        return false;
      }
    });
    if (!self) problems.push('This page does not list itself');
    add({
      id: 'language.hreflang',
      title: 'Language versions (hreflang)',
      level: 'low',
      status: problems.length ? 'fail' : 'pass',
      summary: problems.length ? `${problems.length} problem(s) in ${alts.length} hreflang links` : `${alts.length} language versions linked correctly`,
      evidence: problems.slice(0, 6),
      why: 'hreflang tells Google which language version to show to which visitors.',
      fix: 'Every language version should list all versions (itself included) plus an x-default, with full https:// addresses.',
    });
  }
}
