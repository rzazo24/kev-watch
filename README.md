# KEV Watch

A small Nostr bot: every vulnerability that CISA adds to its
[Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
becomes a note, built only from the fields of the official JSON feed (no AI, no rewording), with the
vendor's advisory and the NVD entry. When more than three go out at once, they go as one list.

Only entries with a **CVSS base score of 8 or more** are posted, plus every entry CISA marks as used in
ransomware campaigns, and every entry whose CISA description says it lets an unauthenticated attacker execute
code or commands, whatever its score (`MIN_SCORE` and `unauthenticatedExecution` in `src/kev.ts`): vendors sometimes
rate those low (Cisco gave 6.5 to a root command injection, CVE-2026-131530). The score comes from the NVD API
(NVD's own CVSS 3.1, else the reporter's 3.1, else 4.0, else 3.0). An entry NVD has no score for yet is
asked again on every run; after 48 hours it is posted anyway, saying the score is not published. In the
60 days before launch this would have posted 51 of 81 entries, about six a week.

Account: `npub136es49h0ajc9xg9vtzqt4hkesgl73f34kwyucjms84zpgxgtleqq4y7mgc` (profile marked `bot: true`, NIP-24).
Not affiliated with CISA.

CISA sometimes links an entry to ransomware weeks after adding it. The bot notices: if it had posted
the entry, it replies under that note with the update; if it had left it out (score under 8), it posts it
now, as ransomware entries are always posted.

## How it runs

A systemd user timer starts `node src/main.ts` every 30 minutes (Node 24 runs the TypeScript directly, no build). Each run:

1. downloads the feed and keeps the entries not looked at yet (the state file remembers every CVE posted or left out);
2. asks NVD for their score (a few seconds apart) and posts, leaves out or keeps waiting for a score;
3. signs their notes and **saves them in the state before sending**, so a crash retries the same signed
   notes and never posts twice;
4. sends every waiting note to the relays that have not taken it, until 2 have (or 48 h pass).

A run that finds more than 25 new entries at once posts nothing and fails: that means a lost state
file or a changed feed, not a normal day.

## Files

| What | Where |
|---|---|
| Secret key (hex, mode 600, never printed) | `~/.config/kev-watch/key` (`KEV_KEY_FILE`) |
| State: CVEs posted, notes waiting | `~/.local/state/kev-watch/state.json` (`KEV_STATE`) |
| Relays | `src/profile.ts` (`KEV_RELAYS` to override) |
| Log | `journalctl --user -u kev-watch` |
| Heartbeat (optional) | `~/.config/kev-watch/ping-url` (`KEV_PING_FILE`): a [healthchecks.io](https://healthchecks.io) URL pinged after every run, `/fail` with the error when a run fails |
| Avatar | `assets/avatar.svg` → `assets/avatar.png`, on Blossom (`scripts/blossom-upload.ts`) |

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

## License

MIT, see [LICENSE](LICENSE).
