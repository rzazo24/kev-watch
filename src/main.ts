// KEV Watch: run every half hour by a systemd timer. Reads CISA's KEV feed, posts what is new, and keeps retrying a note until enough relays took it.
//
//   npm start                 one run (what the timer does)
//   npm start -- --init       first time only: remember the whole catalog as already posted (no notes)
//   npm start -- --dry-run    print the notes a run would post; nothing is signed, sent or remembered
//   npm start -- --profile    publish the profile (kind 0) and the relay list (kind 10002)
//   npm start -- --status     what is remembered and what is still waiting for relays
//
// Environment: KEV_KEY_FILE (default ~/.config/kev-watch/key, hex, mode 600), KEV_STATE (default ~/.local/state/kev-watch/state.json),
// KEV_RELAYS (comma-separated, default in profile.ts).
import { mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { finalizeEvent, getPublicKey, nip19, type Event } from 'nostr-tools'
import { SimplePool } from 'nostr-tools/pool'
import { decide, FEED_URL, newEntries, notesFor, NVD_URL, parseCatalog, scoreFromNvd, type Entry, type Template } from './kev.ts'
import { DEFAULT_RELAYS, PROFILE } from './profile.ts'

const KEY_FILE = process.env.KEV_KEY_FILE ?? join(homedir(), '.config/kev-watch/key')
const STATE_FILE = process.env.KEV_STATE ?? join(homedir(), '.local/state/kev-watch/state.json')
const RELAYS = (process.env.KEV_RELAYS?.split(',').map((r) => r.trim()).filter(Boolean)) ?? DEFAULT_RELAYS
/** A note is done when this many relays took it, or after GIVE_UP_HOURS of trying. */
const ENOUGH_RELAYS = 2
const GIVE_UP_HOURS = 48
/** More new entries than this at once means something is off (a lost state file, a changed feed): nothing is posted, the run fails. */
const TOO_MANY = 25

interface Pending { event: Event; cves: string[]; ok: string[]; firstTry: number }
/** An entry seen without a CVSS score yet: NVD is asked again on every run, for up to WAIT_HOURS. */
interface Waiting { cve: string; since: number }
interface State { seen: string[]; pending: Pending[]; waiting?: Waiting[]; catalogVersion?: string; lastRun?: string }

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

/** The bot's secret key. It is read here and never printed or logged. */
function loadKey(): Uint8Array {
  const st = statSync(KEY_FILE)
  if (st.mode & 0o077) throw new Error(`${KEY_FILE} must be readable by its owner only (chmod 600)`)
  const hex = readFileSync(KEY_FILE, 'utf8').trim()
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error(`${KEY_FILE} does not hold a 64-character hex key`)
  return Uint8Array.from(hex.match(/../g)!.map((b) => parseInt(b, 16)))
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

/** Sends an event to the relays that have not taken it yet; returns the ones that did now. */
async function send(pool: SimplePool, event: Event, relays: string[]): Promise<string[]> {
  const results = await Promise.allSettled(pool.publish(relays, event).map((p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 15_000))])))
  const ok: string[] = []
  results.forEach((r, i) => { if (r.status === 'fulfilled') ok.push(relays[i]!); else log(`  ${relays[i]}: ${r.reason instanceof Error ? r.reason.message : String(r.reason)}`) })
  return ok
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
  if (post.length) {
    const key = loadKey()
    for (const { cves, template } of notesFor(post, now(), found)) {
      const event = finalizeEvent(template, key)
      state.pending.push({ event, cves, ok: [], firstTry: now() })
      state.seen.push(...cves)
      log(`new: ${cves.join(', ')}`)
    }
  }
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

const arg = process.argv[2]
const job = arg === '--init' ? init() : arg === '--dry-run' ? dryRun() : arg === '--profile' ? profile() : arg === '--status' ? Promise.resolve(status()) : arg ? Promise.reject(new Error(`unknown option ${arg}`)) : run()
job.then(() => process.exit(0), (e: unknown) => { log('error:', e instanceof Error ? e.message : String(e)); process.exit(1) })
