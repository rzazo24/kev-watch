// Uploads a file to a Blossom server, signed with the bot's key (BUD-02, kind 24242), and prints its URL.
//   node scripts/blossom-upload.ts assets/avatar.png [https://blossom.primal.net]
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { finalizeEvent } from 'nostr-tools'
import { loadKey } from '../src/key.ts'

const [file, server = 'https://blossom.primal.net'] = process.argv.slice(2)
if (!file) { console.error('usage: node scripts/blossom-upload.ts <file> [server]'); process.exit(1) }
const body = readFileSync(file), hash = createHash('sha256').update(body).digest('hex'), now = Math.floor(Date.now() / 1000)
const type = file.endsWith('.png') ? 'image/png' : file.endsWith('.jpg') ? 'image/jpeg' : 'application/octet-stream'
const auth = finalizeEvent({ kind: 24242, created_at: now, content: `Upload ${file.split('/').at(-1)}`, tags: [['t', 'upload'], ['x', hash], ['expiration', String(now + 300)]] }, loadKey())
const res = await fetch(`${server.replace(/\/$/, '')}/upload`, { method: 'PUT', body, headers: { authorization: 'Nostr ' + Buffer.from(JSON.stringify(auth)).toString('base64'), 'content-type': type, 'x-sha-256': hash } })
const text = await res.text()
if (!res.ok) { console.error(`${res.status} ${res.headers.get('x-reason') ?? ''} ${text.slice(0, 300)}`); process.exit(1) }
const desc = JSON.parse(text) as { url: string; sha256: string }
if (desc.sha256 !== hash) { console.error('the server stored a different file'); process.exit(1) }
console.log(desc.url)
