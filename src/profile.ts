// Who the bot says it is, and where it publishes. Changing these needs `npm start -- --profile` to publish them again.
import { nip19 } from 'nostr-tools'

export const OWNER = '67a69f6937afaa0ab6604c833b1010da2b12ce9c714c59342c16f68c098375f1'

export const DEFAULT_RELAYS = [
  'wss://relay.hivescope.xyz',
  'wss://relay.damus.io',
  'wss://nos.lol',
  'wss://relay.primal.net',
  'wss://nostr.mom',
]

export const PROFILE = {
  name: 'KEV Watch',
  display_name: 'KEV Watch',
  about: [
    'Bot. Posts the vulnerabilities that CISA adds to its Known Exploited Vulnerabilities (KEV) catalog, flaws being exploited in real attacks, when their CVSS score is 8 or higher, plus any used in ransomware or allowing unauthenticated code execution, whatever the score.',
    'Every note is built from the official CISA and NVD data only (no AI, no rewording), with the vendor advisory and the NVD entry.',
    'Not affiliated with CISA.',
    `Run by nostr:${nip19.npubEncode(OWNER)}`,
  ].join('\n\n'),
  // assets/avatar.png, uploaded with scripts/blossom-upload.ts
  picture: 'https://blossom.primal.net/6cfc80f4fe799b0eb6346a3835956c1a938062f454344052f9de67f7ec24be6c.png',
  bot: true,
}
