// The pure part: reading CISA's Known Exploited Vulnerabilities catalog, finding what is new, and writing the notes. No network, no clock, no files.

export const FEED_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
export const CATALOG_URL = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
/** More new entries than this in one run go out as a single list note instead of one note each. */
export const GROUP_OVER = 3
const MAX_DESCRIPTION = 420
/** Posted when the CVSS base score reaches this, or, whatever the score, when CISA says ransomware campaigns use it. */
export const MIN_SCORE = 8
export const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
/** How long to keep asking NVD for a score that is not there yet; after that the entry is posted without one. */
export const WAIT_HOURS = 48
const HASHTAGS = ['security', 'cve', 'kev']

export interface Entry {
  cveID: string
  vendorProject: string
  product: string
  vulnerabilityName: string
  dateAdded: string
  shortDescription: string
  dueDate: string
  knownRansomwareCampaignUse: string
  notes: string
}

export interface Template { kind: number; created_at: number; tags: string[][]; content: string }

const CVE = /^CVE-\d{4}-\d{4,}$/
const DATE = /^\d{4}-\d{2}-\d{2}$/

/** The entries of the catalog that look sane; anything malformed is left out rather than posted. Throws if it is not the catalog at all. */
export function parseCatalog(json: unknown): Entry[] {
  const list = (json as { vulnerabilities?: unknown } | null)?.vulnerabilities
  if (!Array.isArray(list)) throw new Error('not a KEV catalog: no vulnerabilities array')
  const str = (o: Record<string, unknown>, k: string) => (typeof o[k] === 'string' ? (o[k] as string).trim() : '')
  const out: Entry[] = []
  for (const raw of list) {
    if (!raw || typeof raw !== 'object') continue
    const o = raw as Record<string, unknown>
    const e: Entry = {
      cveID: str(o, 'cveID'), vendorProject: str(o, 'vendorProject'), product: str(o, 'product'), vulnerabilityName: str(o, 'vulnerabilityName'),
      dateAdded: str(o, 'dateAdded'), shortDescription: str(o, 'shortDescription'), dueDate: str(o, 'dueDate'),
      knownRansomwareCampaignUse: str(o, 'knownRansomwareCampaignUse'), notes: str(o, 'notes'),
    }
    if (CVE.test(e.cveID) && DATE.test(e.dateAdded) && e.vendorProject && e.product) out.push(e)
  }
  return out
}

/** What has not been posted yet, oldest first (in the catalog's order within a day). */
export function newEntries(entries: readonly Entry[], seen: ReadonlySet<string>): Entry[] {
  return entries.filter((e) => !seen.has(e.cveID)).map((e, i) => ({ e, i })).sort((a, b) => a.e.dateAdded.localeCompare(b.e.dateAdded) || a.i - b.i).map(({ e }) => e)
}

/** The vendor's own advisory, from the entry's notes: the first link that is not CISA's or NVD's, without tracking parameters. */
export function vendorLink(notes: string): string | null {
  for (const m of notes.matchAll(/https?:\/\/[^\s;,]+/g)) {
    let u: URL
    try { u = new URL(m[0]) } catch { continue }
    if (u.protocol !== 'https:' || /(^|\.)cisa\.gov$/.test(u.hostname) || u.hostname === 'nvd.nist.gov') continue
    for (const k of [...u.searchParams.keys()]) if (k.startsWith('utm_')) u.searchParams.delete(k)
    return u.toString()
  }
  return null
}

/** "Microsoft Exchange Server Improper … Vulnerability" → "Improper …" (the vendor and product are already on the line). */
export function shortName(e: Entry): string {
  let n = e.vulnerabilityName.replace(/\s+Vulnerability$/i, '')
  for (const prefix of [`${e.vendorProject} ${e.product} `, `${e.product} `, `${e.vendorProject} `]) {
    if (n.toLowerCase().startsWith(prefix.toLowerCase())) { n = n.slice(prefix.length); break }
  }
  return n || e.vulnerabilityName
}

/** The description, cut at a sentence (or a word) if it is long. */
export function clip(text: string, max = MAX_DESCRIPTION): string {
  const t = text.replace(/\s+/g, ' ').trim()
  if (t.length <= max) return t
  const cut = t.slice(0, max), dot = cut.lastIndexOf('. ')
  return dot > max / 2 ? cut.slice(0, dot + 1) : cut.slice(0, cut.lastIndexOf(' ')) + '…'
}

/** The CVSS base score of an NVD answer: NVD's own CVSS 3.1 first, then the reporter's (CNA) 3.1, then any 4.0, then any 3.0. Null if none. */
export function scoreFromNvd(json: unknown): number | null {
  const cve = (json as { vulnerabilities?: { cve?: { metrics?: Record<string, unknown> } }[] } | null)?.vulnerabilities?.[0]?.cve
  const metrics = cve?.metrics ?? {}
  const list = (k: string) => (Array.isArray(metrics[k]) ? (metrics[k] as { type?: string; cvssData?: { baseScore?: unknown } }[]) : [])
  const valid = (x: { cvssData?: { baseScore?: unknown } }) => typeof x.cvssData?.baseScore === 'number' && x.cvssData.baseScore >= 0 && x.cvssData.baseScore <= 10
  const order = [
    ...list('cvssMetricV31').filter((x) => x.type === 'Primary'), ...list('cvssMetricV31').filter((x) => x.type !== 'Primary'),
    ...list('cvssMetricV40'), ...list('cvssMetricV30'),
  ]
  const best = order.find(valid)
  return best ? (best.cvssData!.baseScore as number) : null
}

export const severity = (score: number) => (score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low')
export const ransomware = (e: Entry) => e.knownRansomwareCampaignUse.toLowerCase() === 'known'

/** Unauthenticated code execution, by CISA's own description. Posted whatever the score: a vendor can rate it low (Cisco gave 6.5 to a root
 *  command injection in Secure Email Gateway, CVE-2026-131530, by marking its impact "low"), and the score alone would leave it out. */
export function unauthenticatedExecution(e: Entry): boolean {
  const d = e.shortDescription
  return /\b(unauthenticated|without (prior )?authentication|no authentication)\b/i.test(d)
    && /\b(execut(e|ion of|ing) (arbitrary |remote |malicious )?(code|commands?|scripts?)|((remote|arbitrary|root-level|root) )?(code|command) execution)\b/i.test(d)
}

/** What to do with an entry: post it, leave it out (below the threshold), or wait for NVD to publish its score.
 *  `score` undefined: NVD has none yet (or did not answer). `waitingSince`: when it was first seen without a score (unix seconds). */
export function decide(e: Entry, score: number | null | undefined, waitingSince: number, now: number): 'post' | 'skip' | 'wait' {
  if (ransomware(e) || unauthenticatedExecution(e)) return 'post'
  if (typeof score === 'number') return score >= MIN_SCORE ? 'post' : 'skip'
  return now - waitingSince >= WAIT_HOURS * 3600 ? 'post' : 'wait'
}

const scoreText = (score: number | null | undefined) => (typeof score === 'number' ? `CVSS ${score.toFixed(1)} (${severity(score)})` : 'CVSS not published yet')

const nvd = (cve: string) => `https://nvd.nist.gov/vuln/detail/${cve}`
const tags = (cves: readonly string[]) => [...HASHTAGS.map((t) => ['t', t]), ...cves.map((c) => ['t', c.toLowerCase()])]

/** One note for one entry. */
export function noteFor(e: Entry, createdAt: number, score?: number | null): Template {
  const vendor = vendorLink(e.notes)
  const lines = [
    `⚠️ Exploited in the wild: ${e.cveID}`,
    `${e.vendorProject} ${e.product}: ${shortName(e)}`,
    scoreText(score),
    '',
    clip(e.shortDescription),
    '',
    ...(ransomware(e) ? ['Used in ransomware campaigns.'] : []),
    `Added to CISA KEV: ${e.dateAdded}${e.dueDate ? ` · US federal deadline: ${e.dueDate}` : ''}`,
    '',
    ...(vendor ? [vendor] : []),
    nvd(e.cveID),
    '',
    HASHTAGS.map((t) => '#' + t).join(' '),
  ]
  return { kind: 1, created_at: createdAt, tags: tags([e.cveID]), content: lines.join('\n') }
}

/** One note for many entries added at once (a list, each with its NVD link). */
export function groupNote(list: readonly Entry[], createdAt: number, scores: ReadonlyMap<string, number | null> = new Map()): Template {
  const lines = [
    `⚠️ CISA added ${list.length} actively exploited vulnerabilities to KEV:`,
    '',
    ...list.flatMap((e) => { const sc = scores.get(e.cveID); return [`• ${e.cveID}${typeof sc === 'number' ? ` (${sc.toFixed(1)})` : ''}: ${e.vendorProject} ${e.product}, ${shortName(e)}${ransomware(e) ? ' (ransomware)' : ''}`, `  ${nvd(e.cveID)}`] }),
    '',
    CATALOG_URL,
    '',
    HASHTAGS.map((t) => '#' + t).join(' '),
  ]
  return { kind: 1, created_at: createdAt, tags: tags(list.map((e) => e.cveID)), content: lines.join('\n') }
}

/** The notes for a run: one each, or a single list when CISA added many at once. Each comes with the CVEs it covers. */
export function notesFor(list: readonly Entry[], createdAt: number, scores: ReadonlyMap<string, number | null> = new Map()): { cves: string[]; template: Template }[] {
  if (!list.length) return []
  if (list.length > GROUP_OVER) return [{ cves: list.map((e) => e.cveID), template: groupNote(list, createdAt, scores) }]
  return list.map((e, i) => ({ cves: [e.cveID], template: noteFor(e, createdAt + i, scores.get(e.cveID)) }))
}

/** Entries already handled (posted or left out) that CISA now says ransomware campaigns use, and did not when the bot last looked. */
export function ransomwareFlips(entries: readonly Entry[], handled: ReadonlySet<string>, knownRansomware: ReadonlySet<string>): Entry[] {
  return entries.filter((e) => ransomware(e) && handled.has(e.cveID) && !knownRansomware.has(e.cveID))
}

/** The note for an entry that is now linked to ransomware: a short reply under the bot's earlier note about it, or, if it was left out
 *  (score under the threshold), a full note of its own. */
export function ransomwareNote(e: Entry, createdAt: number, earlier: { id: string; pubkey: string; relay: string } | null, score?: number | null): Template {
  if (!earlier) {
    const note = noteFor(e, createdAt, score)
    return { ...note, tags: [...note.tags, ['t', 'ransomware']], content: note.content.replace(/^⚠️ Exploited in the wild: /, '⚠️ Now linked to ransomware campaigns: ').replace(/(#\w+)$/, '$1 #ransomware') }
  }
  const lines = [
    `🔴 Update: ${e.cveID} is now linked to ransomware campaigns, according to CISA.`,
    '',
    `${e.vendorProject} ${e.product}: ${shortName(e)}`,
    nvd(e.cveID),
    '',
    [...HASHTAGS, 'ransomware'].map((t) => '#' + t).join(' '),
  ]
  return {
    kind: 1, created_at: createdAt, content: lines.join('\n'),
    tags: [['e', earlier.id, earlier.relay, 'root', earlier.pubkey], ['p', earlier.pubkey], ...tags([e.cveID]), ['t', 'ransomware']],
  }
}
