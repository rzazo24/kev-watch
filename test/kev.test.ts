import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { clip, decide, GROUP_OVER, MIN_SCORE, newEntries, noteFor, notesFor, parseCatalog, ransomwareFlips, ransomwareNote, scoreFromNvd, shortName, unauthenticatedExecution, vendorLink, WAIT_HOURS, type Entry } from '../src/kev.ts'

const fixture = JSON.parse(readFileSync(new URL('./fixture.json', import.meta.url), 'utf8')) as { vulnerabilities: Entry[] }
const entries = parseCatalog(fixture)
const exchange = entries.find((e) => e.cveID === 'CVE-2026-145693')!

describe('parseCatalog', () => {
  it('reads the real feed', () => { expect(entries.length).toBe(4); expect(exchange.product).toBe('Exchange Server') })
  it('refuses something that is not the catalog', () => { expect(() => parseCatalog({ foo: 1 })).toThrow() })
  it('leaves out malformed entries', () => {
    expect(parseCatalog({ vulnerabilities: [{ cveID: 'nope', vendorProject: 'a', product: 'b', dateAdded: '2026-01-01' }, null, { ...exchange, dateAdded: 'x' }] })).toEqual([])
  })
})

describe('newEntries', () => {
  it('returns only the unseen, oldest first', () => {
    const fresh = newEntries(entries, new Set(['CVE-2026-80325']))
    expect(fresh.map((e) => e.cveID)).not.toContain('CVE-2026-80325')
    expect(fresh.map((e) => e.dateAdded)).toEqual([...fresh.map((e) => e.dateAdded)].sort())
  })
})

describe('vendorLink', () => {
  it('takes the vendor advisory, not CISA or NVD, and drops tracking parameters', () => {
    expect(vendorLink(exchange.notes)).toBe('https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145693')
    expect(vendorLink('see https://example.com/a?utm_source=x&id=2 ; https://nvd.nist.gov/x')).toBe('https://example.com/a?id=2')
    expect(vendorLink('BOD: https://www.cisa.gov/x ; https://nvd.nist.gov/vuln/detail/CVE-1')).toBeNull()
  })
  it('never takes a plain http link', () => { expect(vendorLink('http://example.com/a')).toBeNull() })
})

describe('notes', () => {
  it('shortens the name and keeps the description', () => {
    expect(shortName(exchange)).toBe('Improper Neutralization of Input During Web Page Generation (Cross-site Scripting)')
    const n = noteFor(exchange, 100)
    expect(n.content).toContain('⚠️ Exploited in the wild: CVE-2026-145693')
    expect(n.content).toContain('Microsoft Exchange Server: Improper Neutralization')
    expect(n.content).toContain('US federal deadline: 2026-12-10')
    expect(n.content).toContain('https://nvd.nist.gov/vuln/detail/CVE-2026-145693')
    expect(n.content).not.toContain('ransomware')
    expect(n.tags).toContainEqual(['t', 'cve-2026-145693'])
  })
  it('says when it is used by ransomware', () => {
    const r = entries.find((e) => e.knownRansomwareCampaignUse === 'Known')!
    expect(noteFor(r, 1).content).toContain('Used in ransomware campaigns.')
  })
  it('clips long descriptions at a sentence', () => {
    const long = 'First sentence here. ' + 'word '.repeat(200)
    expect(clip(long, 30)).toBe('First sentence here.')
    expect(clip('a '.repeat(100), 50).endsWith('…')).toBe(true)
  })
  it('one note each, or one list when many came at once', () => {
    expect(notesFor(entries.slice(0, GROUP_OVER), 1)).toHaveLength(GROUP_OVER)
    const many = Array.from({ length: GROUP_OVER + 1 }, (_, i) => ({ ...exchange, cveID: `CVE-2026-1000${i}` }))
    const [one, ...rest] = notesFor(many, 1)
    expect(rest).toEqual([])
    expect(one!.cves).toHaveLength(GROUP_OVER + 1)
    expect(one!.template.content).toContain(`CISA added ${GROUP_OVER + 1} actively exploited`)
  })
})

const nvdAnswer = (metrics: Record<string, unknown>) => ({ vulnerabilities: [{ cve: { metrics } }] })
const m = (type: string, baseScore: unknown) => ({ type, cvssData: { baseScore } })

describe('scoreFromNvd', () => {
  it("prefers NVD's own 3.1, then the reporter's 3.1, then 4.0, then 3.0", () => {
    expect(scoreFromNvd(nvdAnswer({ cvssMetricV40: [m('Secondary', 9.3)], cvssMetricV31: [m('Secondary', 9.1), m('Primary', 9.9)] }))).toBe(9.9)
    expect(scoreFromNvd(nvdAnswer({ cvssMetricV40: [m('Secondary', 9.3)], cvssMetricV31: [m('Secondary', 9.1)] }))).toBe(9.1)
    expect(scoreFromNvd(nvdAnswer({ cvssMetricV40: [m('Secondary', 7.3)], cvssMetricV30: [m('Primary', 5)] }))).toBe(7.3)
    expect(scoreFromNvd(nvdAnswer({ cvssMetricV30: [m('Primary', 5)] }))).toBe(5)
  })
  it('is null with no score, or nonsense', () => {
    expect(scoreFromNvd(nvdAnswer({ ssvcV203: [{}] }))).toBeNull()
    expect(scoreFromNvd(nvdAnswer({ cvssMetricV31: [m('Primary', 42), m('Primary', '9')] }))).toBeNull()
    expect(scoreFromNvd({ vulnerabilities: [] })).toBeNull()
    expect(scoreFromNvd(null)).toBeNull()
  })
})

describe('decide', () => {
  const t = 1_000_000
  it(`posts from ${MIN_SCORE} up, leaves out the rest`, () => {
    expect(decide(exchange, MIN_SCORE, t, t)).toBe('post')
    expect(decide(exchange, MIN_SCORE - 0.1, t, t)).toBe('skip')
  })
  it('always posts what ransomware uses', () => {
    expect(decide({ ...exchange, knownRansomwareCampaignUse: 'Known' }, 2, t, t)).toBe('post')
  })
  it(`waits for a score, up to ${WAIT_HOURS} h, then posts without one`, () => {
    expect(decide(exchange, undefined, t, t + 3600)).toBe('wait')
    expect(decide(exchange, null, t, t + WAIT_HOURS * 3600)).toBe('post')
  })
  it('says the score in the note', () => {
    expect(noteFor(exchange, 1, 9.3).content).toContain('CVSS 9.3 (critical)')
    expect(noteFor(exchange, 1, 8).content).toContain('CVSS 8.0 (high)')
    expect(noteFor(exchange, 1).content).toContain('CVSS not published yet')
  })
})

describe('ransomware flips', () => {
  const known = { ...exchange, knownRansomwareCampaignUse: 'Known' }
  it('finds handled entries that became ransomware since the last look', () => {
    expect(ransomwareFlips([known], new Set([known.cveID]), new Set())).toEqual([known])
    expect(ransomwareFlips([known], new Set([known.cveID]), new Set([known.cveID]))).toEqual([])
    expect(ransomwareFlips([known], new Set(), new Set())).toEqual([]) // not handled yet: the normal path posts it
    expect(ransomwareFlips([exchange], new Set([exchange.cveID]), new Set())).toEqual([])
  })
  it('replies under the earlier note', () => {
    const n = ransomwareNote(known, 5, { id: 'a'.repeat(64), pubkey: 'b'.repeat(64), relay: 'wss://r' })
    expect(n.content).toMatch(/^🔴 Update: CVE-2026-145693 is now linked to ransomware campaigns/)
    expect(n.tags).toContainEqual(['e', 'a'.repeat(64), 'wss://r', 'root', 'b'.repeat(64)])
    expect(n.tags).toContainEqual(['p', 'b'.repeat(64)])
    expect(n.tags).toContainEqual(['t', 'ransomware'])
  })
  it('posts a full note when the entry had been left out', () => {
    const n = ransomwareNote(known, 5, null, 6.1)
    expect(n.content).toMatch(/^⚠️ Now linked to ransomware campaigns: CVE-2026-145693/)
    expect(n.content).toContain('CVSS 6.1 (medium)')
    expect(n.content).toContain('Used in ransomware campaigns.')
    expect(n.tags.some((t) => t[0] === 'e')).toBe(false)
    expect(n.content.endsWith('#kev #ransomware')).toBe(true)
  })
})

describe('unauthenticated code execution is posted whatever the score', () => {
  const cisco = { ...exchange, cveID: 'CVE-2026-131530', vendorProject: 'Cisco', product: 'Secure Email Gateway', shortDescription: 'Cisco AsyncOS Software for Cisco Secure Email Gateway contains an improper neutralization of directives in dynamically evaluated code vulnerability in the Anti-Spam engine\'s email-header parsing logic. An unauthenticated remote attacker can send a crafted email containing arbitrary code in certain SMTP headers, which may result in root-level command execution on the underlying operating system.' }
  it('posts the Cisco gateway flaw its vendor rated 6.5', () => {
    expect(unauthenticatedExecution(cisco)).toBe(true)
    expect(decide(cisco, 6.5, 0, 0)).toBe('post')
  })
  it('needs both: no authentication, and code or command execution', () => {
    expect(unauthenticatedExecution({ ...exchange, shortDescription: 'An unauthenticated attacker can read files.' })).toBe(false)
    expect(unauthenticatedExecution({ ...exchange, shortDescription: 'An authenticated user can execute arbitrary code.' })).toBe(false)
    expect(unauthenticatedExecution({ ...exchange, shortDescription: 'Allows remote code execution without authentication.' })).toBe(true)
    expect(decide({ ...exchange, shortDescription: 'An authenticated user can execute arbitrary code.' }, 6.5, 0, 0)).toBe('skip')
  })
})
