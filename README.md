# H1 ScopeWatch

A cloud-based, **read-only** monitor for open, public HackerOne programs (bug bounties and VDPs). It reads official API metadata — never scans target assets — and sends alerts for new public programs, in-scope additions, bounty eligibility changes, and edits to in-scope asset details.

## Start here

1. Generate a HackerOne personal **Hacker API** token at [HackerOne API settings](https://hackerone.com/settings/api_token). Copy the API username and token shown there.
2. For **Gmail notifications**, use a dedicated sender Gmail account if possible. Enable 2-Step Verification for that account and create a [Google app password](https://myaccount.google.com/apppasswords) named H1 ScopeWatch. Do not use your regular Google password. App passwords give ongoing Google account access and can be revoked; Google may not offer them for some accounts. Alternatively, configure Telegram (below).
3. Open [this repository's Actions secrets](https://github.com/rs-ragul/H1-ScopeWatch/settings/secrets/actions). Add the following secrets individually.

| Name | Value |
|---|---|
| H1_API_USERNAME | HackerOne API username |
| H1_API_TOKEN | HackerOne API token |
| GMAIL_ADDRESS | Gmail sender address |
| GMAIL_APP_PASSWORD | Generated Google app password |
| EMAIL_TO | Optional recipient address; defaults to sender |

Never commit secrets or share them in chat. If using Telegram instead, omit both Gmail secrets and add `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` (create a bot via @BotFather, start a private chat, obtain the chat ID using the Bot API). Gmail takes precedence if both channels are configured.

4. Open [Actions](https://github.com/rs-ragul/H1-ScopeWatch/actions), select **H1 ScopeWatch**, click **Run workflow**, tick **Test API and alert delivery without scanning all programs**, then run. A successful test sends a notification and does not alter the scope baseline.
5. Run again with the test option unchecked, or wait for the scheduled scan. The first baseline records existing scopes without treating them as new. Later changes trigger alerts. Unavailable programs are retried.

## Signal Directory

The separate **HackerOne Signal Directory** workflow refreshes a public-program directory every day at 07:03 IST (01:33 UTC), subject to GitHub scheduling delays. It also supports manual runs from [Actions](https://github.com/rs-ragul/H1-ScopeWatch/actions/workflows/signal-directory.yml).

After the first successful run, open [the Signal directory](signal-directory/README.md) or [download the CSV](signal-directory/programs.csv). Programs are sorted by minimum Signal, with explicit no-requirement programs first and unavailable requirements last. Both bounty and non-bounty public programs are included, with submission state. No personal eligibility, private program names, or credentials are published. The existing scope monitor remains separate.

## Schedule and limits

- At minutes 7 and 37 each hour; GitHub schedules can be delayed or skipped under load.
- HackerOne's structured-scope API rate limit is 50 requests/minute; the bot throttles to below 40. A scan of 800 programs takes at least ~21 minutes plus pagination/network time. Overrunning scans serialize; detection isn't instantaneous.
- Public standard GitHub-hosted runners are free. Public scheduled workflows can disable after 60 days of repository inactivity. Check periodically.
- The repository contains public metadata fingerprints and scope IDs, never tokens or private program records. This implementation intentionally excludes private and closed programs.
- Gmail batches changes by program; delivery is subject to Gmail sending limits. Temporary failures can cause repeated notifications.
- Some non-asset updates (e.g. separate bounty-table changes, policy announcements, removals) are not detected yet. Confirm all scope, restrictions and reward eligibility on HackerOne before testing.

## Tests

Run `python3 -m unittest -v test_scopewatch.py`. The live API and notification test requires secrets.

## Official docs

- [HackerOne Hacker API](https://api.hackerone.com/hacker-resources/)
- [HackerOne rate limits](https://api.hackerone.com/getting-started-hacker-api/)
- [Google app passwords](https://support.google.com/accounts/answer/185833)
- [GitHub Actions secrets](https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-secrets)
