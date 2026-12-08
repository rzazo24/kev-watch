import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { clip, GROUP_OVER, newEntries, noteFor, notesFor, parseCatalog, shortName, vendorLink, type Entry } from '../src/kev.ts'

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
