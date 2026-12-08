// The bot's secret key: read here and never printed or logged.
import { readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

export const KEY_FILE = process.env.KEV_KEY_FILE ?? join(homedir(), '.config/kev-watch/key')

export function loadKey(): Uint8Array {
  const st = statSync(KEY_FILE)
  if (st.mode & 0o077) throw new Error(`${KEY_FILE} must be readable by its owner only (chmod 600)`)
  const hex = readFileSync(KEY_FILE, 'utf8').trim()
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error(`${KEY_FILE} does not hold a 64-character hex key`)
  return Uint8Array.from(hex.match(/../g)!.map((b) => parseInt(b, 16)))
}
