// The pure part: reading CISA's Known Exploited Vulnerabilities catalog, finding what is new, and writing the notes. No network, no clock, no files.

export const FEED_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
export const CATALOG_URL = 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
/** More new entries than this in one run go out as a single list note instead of one note each. */
export const GROUP_OVER = 3
const MAX_DESCRIPTION = 420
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

const nvd = (cve: string) => `https://nvd.nist.gov/vuln/detail/${cve}`
const tags = (cves: readonly string[]) => [...HASHTAGS.map((t) => ['t', t]), ...cves.map((c) => ['t', c.toLowerCase()])]

/** One note for one entry. */
export function noteFor(e: Entry, createdAt: number): Template {
  const vendor = vendorLink(e.notes)
  const ransomware = e.knownRansomwareCampaignUse.toLowerCase() === 'known'
  const lines = [
    `⚠️ Exploited in the wild: ${e.cveID}`,
    `${e.vendorProject} ${e.product}: ${shortName(e)}`,
    '',
    clip(e.shortDescription),
    '',
    ...(ransomware ? ['Used in ransomware campaigns.'] : []),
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
export function groupNote(list: readonly Entry[], createdAt: number): Template {
  const lines = [
    `⚠️ CISA added ${list.length} actively exploited vulnerabilities to KEV:`,
    '',
    ...list.flatMap((e) => [`• ${e.cveID}: ${e.vendorProject} ${e.product}, ${shortName(e)}${e.knownRansomwareCampaignUse.toLowerCase() === 'known' ? ' (ransomware)' : ''}`, `  ${nvd(e.cveID)}`]),
    '',
    CATALOG_URL,
    '',
    HASHTAGS.map((t) => '#' + t).join(' '),
  ]
  return { kind: 1, created_at: createdAt, tags: tags(list.map((e) => e.cveID)), content: lines.join('\n') }
}

/** The notes for a run: one each, or a single list when CISA added many at once. Each comes with the CVEs it covers. */
export function notesFor(list: readonly Entry[], createdAt: number): { cves: string[]; template: Template }[] {
  if (!list.length) return []
  if (list.length > GROUP_OVER) return [{ cves: list.map((e) => e.cveID), template: groupNote(list, createdAt) }]
  return list.map((e, i) => ({ cves: [e.cveID], template: noteFor(e, createdAt + i) }))
}
