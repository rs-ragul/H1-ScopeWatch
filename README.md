# ScopeSentinel

A cloud-based, **read-only multi-platform bug bounty intelligence monitor** for HackerOne, Bugcrowd, Intigriti and YesWeHack. It tracks accessible programs, scope/rules changes and platform-specific submission requirements. It reads API metadata only — it never scans target assets or submits reports.

## HackerOne integration (legacy monitor)

1. Generate a HackerOne personal **Hacker API** token at [HackerOne API settings](https://hackerone.com/settings/api_token). Copy the API username and token shown there.
2. For **Gmail notifications**, use a dedicated sender Gmail account if possible. Enable 2-Step Verification for that account and create a [Google app password](https://myaccount.google.com/apppasswords) named ScopeSentinel. Do not use your regular Google password. App passwords give ongoing Google account access and can be revoked; Google may not offer them for some accounts. Alternatively, configure Telegram (below).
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


## Multi-platform monitoring

A separate **Multi-platform ScopeWatch** workflow is included for YesWeHack, Bugcrowd, and Intigriti. It runs every 30 minutes on GitHub Actions and reuses the existing Gmail/Telegram notification configuration. The existing HackerOne monitor and Signal Directory workflows are left unchanged.

- **YesWeHack:** the directory displays the program's `report_submission_cost` in credits when the API returns it. Cost changes are alerted separately from scope/rules changes. API Apps access must be enabled for your account; follow the official [API Apps guide](https://helpcenter.yeswehack.io/en/articles/508592-api-apps). The implementation uses OAuth refresh credentials and the application access header required by the API Apps setup. Obtain these values from YesWeHack support/API App setup; do not guess them.
- **Bugcrowd:** monitors engagements visible to your authenticated Hacker API account. Access is account-scoped, not a guarantee of every public program. Choose the official US or EU API host matching your account.
- **Intigriti:** uses the Researcher API, which is beta. The integration is experimental until validated against the exact token permissions and live response schema for your account.

### Additional GitHub Secrets

Open [Actions secrets](https://github.com/rs-ragul/H1-ScopeWatch/settings/secrets/actions). Add only the platforms you have API access to; missing platform credentials are skipped.

| Secret | Platform | Value |
|---|---|---|
| `YESWEHACK_CLIENT_ID` | YesWeHack | API App client ID |
| `YESWEHACK_CLIENT_SECRET` | YesWeHack | API App client secret |
| `YESWEHACK_REFRESH_TOKEN` | YesWeHack | Refresh token from the initial OAuth authorization |
| `YESWEHACK_REDIRECT_URI` | YesWeHack | Exact redirect URI configured on the API App |
| `YESWEHACK_APP_HEADER_NAME` | YesWeHack | Application header name supplied during API Apps setup |
| `YESWEHACK_APP_HEADER_VALUE` | YesWeHack | Application header value supplied during API Apps setup |
| `BUGCROWD_API_TOKEN` | Bugcrowd | Hacker API token, including its required authorization prefix |
| `INTIGRITI_API_TOKEN` | Intigriti | Researcher API personal access token |

For Bugcrowd, optionally create repository variable `BUGCROWD_API_URL` with `https://hacker-api.bugcrowd.com` (US) or `https://hacker-api.eu.bugcrowd.net` (EU). If unset, the workflow defaults to the US host.

### Directory and limitations

After a successful run, see [the multi-platform directory](platform-directory/README.md) and [CSV](platform-directory/programs.csv). The first run creates a quiet baseline; later detected program, scope, rules, or YesWeHack credit-cost changes trigger alerts.

The directory includes only programs returned by each authenticated API. It does not claim to contain every platform program. Bugcrowd and Intigriti are not assigned a made-up HackerOne-style per-program Signal minimum. YesWeHack credits are a submission cost, not a Signal score. The integrations are read-only: they do not submit reports, consume credits, or scan target assets.

**Important:** the platform adapters are newly added and need live credential/API validation before relying on them for complete coverage. A platform API may change, restrict account access, or expose only selected programs. Check each workflow run for warnings and verify program details on the platform before submitting.

Official references: [YesWeHack API Apps](https://helpcenter.yeswehack.io/en/articles/508592-api-apps), [YesWeHack credits](https://helpcenter.yeswehack.io/en/articles/711408-yeswehack-credits), [Bugcrowd Hacker API](https://docs.bugcrowd.com/hacker-api/getting-started/), [Intigriti Researcher API](https://kb.intigriti.com/en/articles/8529303-intigriti-researcher-api).
