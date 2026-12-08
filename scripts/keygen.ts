// Creates the bot's key, once: written to KEV_KEY_FILE (default ~/.config/kev-watch/key) readable by its owner only. Only the npub is printed;
// the secret key is never shown. Refuses to overwrite an existing key.
import { existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { generateSecretKey, getPublicKey, nip19 } from 'nostr-tools'

const file = process.env.KEV_KEY_FILE ?? join(homedir(), '.config/kev-watch/key')
if (existsSync(file)) { console.error(`${file} already exists: not overwriting it`); process.exit(1) }
mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
const sk = generateSecretKey()
writeFileSync(file, Buffer.from(sk).toString('hex') + '\n', { mode: 0o600, flag: 'wx' })
console.log(`key written to ${file}\nnpub: ${nip19.npubEncode(getPublicKey(sk))}`)
