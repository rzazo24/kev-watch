# KEV Watch

A small Nostr bot: every vulnerability that CISA adds to its
[Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
becomes a note, built only from the fields of the official JSON feed (no AI, no rewording), with the
vendor's advisory and the NVD entry. When CISA adds more than three at once, they go out as one list.

Account: `npub136es49h0ajc9xg9vtzqt4hkesgl73f34kwyucjms84zpgxgtleqq4y7mgc` (profile marked `bot: true`, NIP-24).
Not affiliated with CISA.

## How it runs

A systemd user timer starts `node src/main.ts` every 30 minutes (Node 24 runs the TypeScript directly, no build). Each run:

1. downloads the feed and keeps the entries not posted yet (the state file remembers every CVE posted);
2. signs their notes and **saves them in the state before sending**, so a crash retries the same signed
   notes and never posts twice;
3. sends every waiting note to the relays that have not taken it, until 2 have (or 48 h pass).

A run that finds more than 25 new entries at once posts nothing and fails: that means a lost state
file or a changed feed, not a normal day.

## Files

| What | Where |
|---|---|
| Secret key (hex, mode 600, never printed) | `~/.config/kev-watch/key` (`KEV_KEY_FILE`) |
| State: CVEs posted, notes waiting | `~/.local/state/kev-watch/state.json` (`KEV_STATE`) |
| Relays | `src/profile.ts` (`KEV_RELAYS` to override) |
| Log | `journalctl --user -u kev-watch` |

## Commands

```bash
npm test                    # unit tests (the pure part: src/kev.ts)
npm run check               # type check
npm run keygen              # create the key, once; prints only the npub
npm start -- --init         # first time: remember the current catalog without posting it
npm start -- --dry-run      # print what a run would post; nothing is signed or sent
npm start -- --profile      # publish the profile and the relay list
npm start -- --status       # account, last run, notes still waiting
npm start                   # one run, what the timer does

# install the timer
cp systemd/kev-watch.* ~/.config/systemd/user/ && systemctl --user daemon-reload && systemctl --user enable --now kev-watch.timer
```
