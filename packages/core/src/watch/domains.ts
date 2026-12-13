// Email defences that help every company, AI agents or not:
// 1. Spoofing: without SPF and an enforced DMARC policy, anyone can send email as your domain,
//    which is how AI written invoice and CEO fraud lands in inboxes looking genuine.
// 2. Lookalikes: phishing and fake invoices come from domains one typo away from yours.
//    Watch generates the likely typos, checks which are registered and can send mail, and lists
//    them for your email filter.

import type { Resolver, WatchFinding } from './types.js';

export async function checkEmailAuth(domain: string, dns: Resolver): Promise<WatchFinding[]> {
  const out: WatchFinding[] = [];
  const txt = await dns.txt(domain).catch(() => [] as string[]);
  const spf = txt.find((t) => t.toLowerCase().startsWith('v=spf1'));
  if (!spf) out.push({ kind: 'email_spoofing', severity: 'high', subject: domain, detail: 'No SPF record, so receivers cannot tell which servers may send your email.', refs: [], action: 'alerted', fix: `Publish a TXT record on ${domain} such as "v=spf1 include:<your mail provider> -all".` });
  else if (/\+all\b/.test(spf)) out.push({ kind: 'email_spoofing', severity: 'high', subject: domain, detail: 'SPF ends in +all, which lets any server send as you.', refs: [], action: 'alerted', fix: 'End the SPF record with -all or ~all.' });
  const dm = (await dns.txt(`_dmarc.${domain}`).catch(() => [] as string[])).find((t) => t.toUpperCase().startsWith('V=DMARC1'));
  if (!dm) out.push({ kind: 'email_spoofing', severity: 'high', subject: domain, detail: 'No DMARC record, so spoofed email using your domain is delivered.', refs: [], action: 'alerted', fix: `Publish TXT _dmarc.${domain} "v=DMARC1; p=quarantine; rua=mailto:dmarc@${domain}", then move to p=reject.` });
  else {
    const p = (dm.match(/\bp=([a-z]+)/i)?.[1] || '').toLowerCase();
    if (p === 'none' || !p) out.push({ kind: 'email_spoofing', severity: 'medium', subject: domain, detail: 'DMARC is set to p=none, so it reports spoofing but does not stop it.', refs: [], action: 'alerted', fix: 'Move DMARC to p=quarantine, then p=reject.' });
  }
  return out;
}

const HOMO: Record<string, string[]> = { o: ['0'], l: ['1', 'i'], i: ['1', 'l'], e: ['3'], a: ['4'], s: ['5'], m: ['rn'], w: ['vv'], g: ['q'] };
const ALT_TLDS = ['com', 'com.au', 'net', 'net.au', 'org', 'co', 'au', 'io', 'info', 'biz'];

/** Likely typo and lookalike domains for a domain, most likely first. */
export function lookalikes(domain: string, max = 120): string[] {
  const d = domain.toLowerCase();
  const dot = d.indexOf('.');
  if (dot < 1) return [];
  const name = d.slice(0, dot), tld = d.slice(dot + 1);
  const names = new Set<string>();
  for (let i = 0; i < name.length; i++) {
    names.add(name.slice(0, i) + name.slice(i + 1));                         // omission
    names.add(name.slice(0, i) + name[i] + name.slice(i));                    // repetition
    if (i < name.length - 1) names.add(name.slice(0, i) + name[i + 1] + name[i] + name.slice(i + 2)); // swap
    for (const h of HOMO[name[i]] || []) names.add(name.slice(0, i) + h + name.slice(i + 1)); // lookalike letters
    if (i > 0) names.add(name.slice(0, i) + '-' + name.slice(i));             // hyphen
  }
  for (const s of ['-au', '-group', '-billing', '-invoice', 'au', '-pay', '-support']) names.add(name + s);
  names.delete(name);
  const out: string[] = [];
  for (const t of ALT_TLDS) if (t !== tld) out.push(`${name}.${t}`);          // same name, other ending
  for (const n of names) if (n.length > 1) out.push(`${n}.${tld}`);
  return [...new Set(out)].slice(0, max);
}

/** Which lookalikes are registered. One that can receive mail (MX) is a ready phishing domain. */
export async function checkLookalikes(domain: string, dns: Resolver, owned: string[] = [], max = 120): Promise<{ findings: WatchFinding[]; tried: number; listed: string[] }> {
  const cands = lookalikes(domain, max).filter((c) => !owned.includes(c));
  const live: Array<{ d: string; mx: boolean }> = [];
  let i = 0;
  const worker = async () => {
    while (i < cands.length) {
      const c = cands[i++];
      const mx = await dns.mx(c).catch(() => [] as string[]);
      if (mx.length) { live.push({ d: c, mx: true }); continue; }
      const a = await dns.a(c).catch(() => [] as string[]);
      if (a.length) live.push({ d: c, mx: false });
    }
  };
  await Promise.all(Array.from({ length: 12 }, worker));
  live.sort((x, y) => Number(y.mx) - Number(x.mx) || x.d.localeCompare(y.d));
  const findings: WatchFinding[] = live.map((l) => ({
    kind: 'lookalike_domain', severity: l.mx ? 'high' : 'medium', subject: l.d,
    detail: `Registered lookalike of ${domain}${l.mx ? ' that can send and receive email' : ' with a website'}.`,
    refs: [], action: 'listed', fix: 'Block it in your email filter (Watch writes the list), and report it to your registrar if it impersonates you.',
  }));
  return { findings, tried: cands.length, listed: live.map((l) => l.d) };
}
