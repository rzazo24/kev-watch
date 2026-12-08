// KEV Watch: run every half hour by a systemd timer. Reads CISA's KEV feed, posts what is new, and keeps retrying a note until enough relays took it.
//
//   npm start                 one run (what the timer does)
//   npm start -- --init       first time only: remember the whole catalog as already posted (no notes)
//   npm start -- --dry-run    print the notes a run would post; nothing is signed, sent or remembered
//   npm start -- --profile    publish the profile (kind 0) and the relay list (kind 10002)
//   npm start -- --status     what is remembered and what is still waiting for relays
//
// Environment: KEV_KEY_FILE (default ~/.config/kev-watch/key, hex, mode 600), KEV_STATE (default ~/.local/state/kev-watch/state.json),
// KEV_RELAYS (comma-separated, default in profile.ts), KEV_PING_FILE (default ~/.config/kev-watch/ping-url: a healthchecks.io URL pinged after
// every run, `/fail` when it fails; no file, no ping).
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { finalizeEvent, getPublicKey, nip19, type Event } from 'nostr-tools'
import { SimplePool } from 'nostr-tools/pool'
import { decide, FEED_URL, newEntries, notesFor, NVD_URL, parseCatalog, ransomware, ransomwareFlips, ransomwareNote, scoreFromNvd, type Entry, type Template } from './kev.ts'
import { loadKey } from './key.ts'
import { DEFAULT_RELAYS, PROFILE } from './profile.ts'

const STATE_FILE = process.env.KEV_STATE ?? join(homedir(), '.local/state/kev-watch/state.json')
const PING_FILE = process.env.KEV_PING_FILE ?? join(homedir(), '.config/kev-watch/ping-url')
const RELAYS = (process.env.KEV_RELAYS?.split(',').map((r) => r.trim()).filter(Boolean)) ?? DEFAULT_RELAYS
/** A note is done when this many relays took it, or after GIVE_UP_HOURS of trying. */
const ENOUGH_RELAYS = 2
const GIVE_UP_HOURS = 48
/** More new entries than this at once means something is off (a lost state file, a changed feed): nothing is posted, the run fails. */
const TOO_MANY = 25

interface Pending { event: Event; cves: string[]; ok: string[]; firstTry: number }
/** An entry seen without a CVSS score yet: NVD is asked again on every run, for up to WAIT_HOURS. */
interface Waiting { cve: string; since: number }
interface State {
  seen: string[]; pending: Pending[]; waiting?: Waiting[]; catalogVersion?: string; lastRun?: string
  /** CVE -> the id of the note that first posted it (a later update replies to it). */
  posted?: Record<string, string>
  /** The handled CVEs CISA already listed as used in ransomware: a new one in the catalog is an update worth a note. */
  ransomware?: string[]
}

const now = () => Math.floor(Date.now() / 1000)
const log = (...a: unknown[]) => console.log(new Date().toISOString(), ...a)

function loadState(): State | null {
  try { const s = JSON.parse(readFileSync(STATE_FILE, 'utf8')) as State; return { ...s, seen: s.seen ?? [], pending: s.pending ?? [] } } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw e
  }
}
function saveState(s: State): void {
  mkdirSync(dirname(STATE_FILE), { recursive: true })
  const tmp = STATE_FILE + '.tmp'
  writeFileSync(tmp, JSON.stringify(s, null, 1) + '\n', { mode: 0o600 })
  renameSync(tmp, STATE_FILE)
}


async function fetchCatalog(): Promise<{ entries: ReturnType<typeof parseCatalog>; version: string | undefined }> {
  const res = await fetch(FEED_URL, { signal: AbortSignal.timeout(60_000), headers: { 'user-agent': 'kev-watch (Nostr bot)' } })
  if (!res.ok) throw new Error(`feed answered ${res.status}`)
  const json = await res.json() as { catalogVersion?: string }
  return { entries: parseCatalog(json), version: json.catalogVersion }
}

/** The CVSS score of each CVE from NVD, a few seconds apart (NVD allows 5 requests in 30 s without an API key). Undefined: no answer. */
async function scores(cves: readonly string[]): Promise<Map<string, number | null | undefined>> {
  const out = new Map<string, number | null | undefined>()
  for (const [i, cve] of cves.entries()) {
    if (i) await new Promise((r) => setTimeout(r, 6500))
    try {
      const res = await fetch(`${NVD_URL}?cveId=${encodeURIComponent(cve)}`, { signal: AbortSignal.timeout(30_000), headers: { 'user-agent': 'kev-watch (Nostr bot)' } })
      if (!res.ok) throw new Error(`NVD answered ${res.status}`)
      const score = scoreFromNvd(await res.json())
      out.set(cve, score ?? undefined) // no score yet: same as no answer, it is asked again
    } catch (e) { log(`  ${cve}: ${e instanceof Error ? e.message : String(e)}`); out.set(cve, undefined) }
  }
  return out
}

/** Splits the entries to look at into what to post (with its score), what to leave out and what to keep waiting for a score. */
async function sort(list: readonly Entry[], waiting: readonly Waiting[]): Promise<{ post: Entry[]; skip: Entry[]; wait: Waiting[]; found: Map<string, number | null> }> {
  const found = await scores(list.map((e) => e.cveID))
  const post: Entry[] = [], skip: Entry[] = [], wait: Waiting[] = [], known = new Map<string, number | null>()
  for (const e of list) {
    const since = waiting.find((w) => w.cve === e.cveID)?.since ?? now(), score = found.get(e.cveID)
    const verdict = decide(e, score, since, now())
    known.set(e.cveID, score ?? null)
    if (verdict === 'post') post.push(e); else if (verdict === 'skip') skip.push(e); else wait.push({ cve: e.cveID, since })
    log(`${e.cveID}: ${typeof score === 'number' ? score.toFixed(1) : 'no score'} → ${verdict}`)
  }
  return { post, skip, wait, found: known }
}

/** Sends an event to the relays that have not taken it yet; returns the ones that did now. A relay whose connection failed is tried once more
 *  at once (relay.damus.io often drops the first connection of a run and takes the second). */
async function send(pool: SimplePool, event: Event, relays: string[], again = true): Promise<string[]> {
  const results = await Promise.allSettled(pool.publish(relays, event).map((p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 15_000))])))
  const ok: string[] = [], retry: string[] = []
  results.forEach((r, i) => {
    if (r.status === 'fulfilled') { ok.push(relays[i]!); return }
    const why = r.reason instanceof Error ? r.reason.message : String(r.reason)
    if (again && /connection failure/.test(why)) retry.push(relays[i]!); else log(`  ${relays[i]}: ${why}`)
  })
  return retry.length ? [...ok, ...await send(pool, event, retry, false)] : ok
}

async function flush(state: State): Promise<void> {
  if (!state.pending.length) return
  const pool = new SimplePool()
  try {
    for (const p of state.pending) {
      const todo = RELAYS.filter((r) => !p.ok.includes(r))
      if (!todo.length) continue
      const ok = await send(pool, p.event, todo)
      p.ok.push(...ok)
      log(`${p.cves.join(', ')}: ${p.ok.length}/${RELAYS.length} relays (${nip19.noteEncode(p.event.id)})`)
    }
  } finally { pool.close(RELAYS) }
  const before = state.pending.length
  state.pending = state.pending.filter((p) => p.ok.length < Math.min(ENOUGH_RELAYS, RELAYS.length) && now() - p.firstTry < GIVE_UP_HOURS * 3600)
  if (state.pending.length) log(`${state.pending.length} note(s) will be retried next run`)
  else if (before) log('all notes delivered')
}

async function run(): Promise<void> {
  const state = loadState()
  if (!state) throw new Error(`no state at ${STATE_FILE}: run once with --init first (it remembers the current catalog, so the bot does not post all of it)`)
  const { entries, version } = await fetchCatalog()
  const waiting = state.waiting ?? []
  const known = new Set([...state.seen, ...state.pending.flatMap((p) => p.cves)])
  const fresh = newEntries(entries, new Set([...known, ...waiting.map((w) => w.cve)]))
  if (fresh.length > TOO_MANY) throw new Error(`${fresh.length} new entries at once: not posting (check ${STATE_FILE})`)
  // the new ones and the ones still waiting for a score (if CISA still lists them)
  const look = newEntries(entries, known).filter((e) => fresh.includes(e) || waiting.some((w) => w.cve === e.cveID))
  const { post, skip, wait, found } = look.length ? await sort(look, waiting) : { post: [], skip: [], wait: [], found: new Map<string, number | null>() }
  state.waiting = wait
  state.seen.push(...skip.map((e) => e.cveID))
  const posted = state.posted ??= {}
  if (post.length) {
    const key = loadKey()
    for (const { cves, template } of notesFor(post, now(), found)) {
      const event = finalizeEvent(template, key)
      state.pending.push({ event, cves, ok: [], firstTry: now() })
      state.seen.push(...cves)
      for (const c of cves) posted[c] = event.id
      log(`new: ${cves.join(', ')}`)
    }
  }
  // entries handled before this run that CISA now links to ransomware (the first time this runs, it only learns which ones already were)
  let flips: Entry[] = []
  if (state.ransomware) {
    flips = ransomwareFlips(entries, known, new Set(state.ransomware))
    if (flips.length > TOO_MANY) throw new Error(`${flips.length} ransomware updates at once: not posting (check ${STATE_FILE})`)
    if (flips.length) {
      const key = loadKey(), me = getPublicKey(key)
      const left = flips.filter((e) => !posted[e.cveID]), leftScores = left.length ? await scores(left.map((e) => e.cveID)) : new Map<string, number | null | undefined>()
      for (const [i, e] of flips.entries()) {
        const earlier = posted[e.cveID] ? { id: posted[e.cveID]!, pubkey: me, relay: RELAYS[0]! } : null
        const event = finalizeEvent(ransomwareNote(e, now() + i, earlier, leftScores.get(e.cveID)), key)
        state.pending.push({ event, cves: [e.cveID], ok: [], firstTry: now() })
        posted[e.cveID] ??= event.id
        log(`ransomware update: ${e.cveID} (${earlier ? 'reply' : 'new note'})`)
      }
    }
  }
  const handled = new Set(state.seen)
  state.ransomware = [...new Set([...(state.ransomware ?? []), ...entries.filter((e) => ransomware(e) && handled.has(e.cveID)).map((e) => e.cveID)])]
  log(`catalog ${version}: ${fresh.length} new (${post.length} posted, ${skip.length} left out, ${wait.length} waiting for a score) · ${flips.length} ransomware update(s)`)
  state.catalogVersion = version; state.lastRun = new Date().toISOString()
  saveState(state) // remembered before sending: a crash halfway retries the same signed notes, it never posts them twice
  await flush(state)
  saveState(state)
}

async function init(): Promise<void> {
  if (loadState()) throw new Error(`${STATE_FILE} already exists: --init is for the first run only`)
  const { entries, version } = await fetchCatalog()
  saveState({ seen: entries.map((e) => e.cveID), pending: [], catalogVersion: version, lastRun: new Date().toISOString() })
  log(`remembered ${entries.length} entries of catalog ${version}; from now on only new ones are posted`)
}

async function dryRun(): Promise<void> {
  const state = loadState()
  const { entries } = await fetchCatalog()
  const known = new Set([...(state?.seen ?? []), ...(state?.pending.flatMap((p) => p.cves) ?? [])])
  // without a state, show what the newest day of the catalog would look like
  const fresh = state ? newEntries(entries, known) : newEntries(entries, new Set()).filter((e, _, all) => e.dateAdded === all.at(-1)!.dateAdded)
  if (!fresh.length) { console.log('nothing new'); return }
  const { post, found } = await sort(fresh.slice(0, TOO_MANY), state?.waiting ?? [])
  if (!post.length) { console.log('nothing to post'); return }
  for (const { template } of notesFor(post, now(), found)) console.log('-----\n' + template.content + '\n')
}

async function profile(): Promise<void> {
  const key = loadKey()
  const templates: Template[] = [
    { kind: 0, created_at: now(), tags: [], content: JSON.stringify(PROFILE) },
    { kind: 10002, created_at: now(), tags: RELAYS.map((r) => ['r', r]), content: '' },
  ]
  const pool = new SimplePool()
  try {
    for (const t of templates) { const ok = await send(pool, finalizeEvent(t, key), RELAYS); log(`kind ${t.kind}: ${ok.length}/${RELAYS.length} relays`) }
  } finally { pool.close(RELAYS) }
}

function status(): void {
  const state = loadState()
  if (!state) { console.log('no state yet (run --init)'); return }
  let npub = '(no key)'
  try { npub = nip19.npubEncode(getPublicKey(loadKey())) } catch { /* shown as no key */ }
  console.log(`account: ${npub}\nrelays: ${RELAYS.join(' ')}\ncatalog: ${state.catalogVersion ?? '?'} · last run: ${state.lastRun ?? 'never'} · remembered: ${state.seen.length}`)
  for (const p of state.pending) console.log(`sending: ${p.cves.join(', ')} · ${p.ok.length} relays so far`)
  for (const w of state.waiting ?? []) console.log(`waiting for a CVSS score: ${w.cve} since ${new Date(w.since * 1000).toISOString()}`)
}

/** Tells healthchecks.io the run went well (or failed, with why), if a ping URL is set up. It never makes a run fail. */
async function ping(failure?: string): Promise<void> {
  let url: string
  try { url = readFileSync(PING_FILE, 'utf8').trim() } catch { return }
  if (!/^https:\/\/\S+$/.test(url)) return
  try { await fetch(failure === undefined ? url : `${url}/fail`, { method: 'POST', body: failure ?? '', signal: AbortSignal.timeout(10_000) }) } catch { /* the next run pings again */ }
}

const arg = process.argv[2]
const job = arg === '--init' ? init() : arg === '--dry-run' ? dryRun() : arg === '--profile' ? profile() : arg === '--status' ? Promise.resolve(status()) : arg ? Promise.reject(new Error(`unknown option ${arg}`)) : run()
job.then(async () => { if (!arg) await ping(); process.exit(0) }, async (e: unknown) => {
  const why = e instanceof Error ? e.message : String(e)
  log('error:', why)
  if (!arg) await ping(why)
  process.exit(1)
})
