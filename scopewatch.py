"""Read-only public HackerOne program metadata monitor (standard library only)."""
import base64
import hashlib
import json
import math
import os
import smtplib
import ssl
from email.message import EmailMessage
import sys
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import Request, urlopen

BASE = "https://api.hackerone.com/v1/hackers/"
STATE = Path("state.json")
FIELDS = ("asset_identifier", "asset_type", "eligible_for_submission", "eligible_for_bounty", "max_severity", "instruction", "confidentiality_requirement", "integrity_requirement", "availability_requirement")


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def snapshot(items):
    result = {}
    for item in items:
        a = item["attributes"]
        result[str(item["id"])] = {"fingerprint": fingerprint({k: a.get(k) for k in FIELDS}), "in_scope": a.get("eligible_for_submission") is True, "bounty": a.get("eligible_for_bounty") is True}
    return result


def changes(old, items):
    current = snapshot(items)
    result = []
    for item in items:
        key = str(item["id"])
        before, after = old.get(key), current[key]
        if not after["in_scope"]:
            continue
        if before is None:
            kind = "NEW IN-SCOPE ASSET"
        elif not before["in_scope"]:
            kind = "NOW IN SCOPE"
        elif after["bounty"] and not before["bounty"]:
            kind = "NOW BOUNTY ELIGIBLE"
        elif before["fingerprint"] != after["fingerprint"]:
            kind = "SCOPE DETAILS CHANGED"
        else:
            continue
        a = item["attributes"]
        result.append(f"{kind}\nAsset: {str(a.get('asset_identifier',''))[:1400]}\nType: {a.get('asset_type')} | Bounty: {'Yes' if after['bounty'] else 'No'} | Max severity: {a.get('max_severity')}")
    return result, current


class Client:
    def __init__(self):
        user, token = os.environ["H1_API_USERNAME"], os.environ["H1_API_TOKEN"]
        self.auth = "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()
        self.last_scope = 0.0

    def get(self, url, scope=False, *, attempts=5, timeout=30):
        parsed = urlparse(url)
        if parsed.scheme != "https" or parsed.netloc != "api.hackerone.com" or not parsed.path.startswith("/v1/hackers/"):
            raise ValueError("Unexpected pagination URL")
        for attempt in range(attempts):
            if scope:
                time.sleep(max(0, 1.55 - (time.monotonic() - self.last_scope)))
                self.last_scope = time.monotonic()
            try:
                req = Request(url, headers={"Authorization": self.auth, "Accept": "application/json"})
                with urlopen(req, timeout=timeout) as response:
                    return json.load(response)
            except HTTPError as e:
                if e.code not in (429, 500, 502, 503, 504) or attempt == attempts - 1:
                    raise RuntimeError(f"HackerOne HTTP {e.code}") from None
                wait = e.headers.get("Retry-After", "")
                time.sleep(max(2 ** attempt * 2, int(wait) if wait.isdigit() else (60 if e.code == 429 else 0)))
            except (URLError, TimeoutError):
                if attempt == attempts - 1:
                    raise RuntimeError("HackerOne network error") from None
                time.sleep(2 ** attempt * 2)

    def pages(self, path, scope=False):
        url = BASE + path + "?" + urlencode({"page[size]": 100})
        seen = set()
        output = []
        while url:
            if url in seen:
                raise RuntimeError("Repeated pagination URL")
            seen.add(url)
            data = self.get(url, scope)
            output.extend(data["data"])
            url = (data.get("links") or {}).get("next")
        return output


def fetch_signal_requirement(client, handle):
    """Best-effort live lookup; never make a scope alert depend on this metadata."""
    try:
        response = client.get(BASE + "programs/" + quote(handle, safe=""),
                              attempts=1, timeout=10)
        if not isinstance(response, dict):
            return "Unavailable"
        resource = response.get("data", response)
        if not isinstance(resource, dict):
            return "Unavailable"
        attributes = resource.get("attributes")
        if not isinstance(attributes, dict) or attributes.get("state") != "public_mode" or attributes.get("handle") != handle:
            return "Unavailable"
        requirements = attributes.get("submission_requirements")
        if not isinstance(requirements, dict) or "signal_requirement" not in requirements:
            return "Unavailable"
        value = requirements["signal_requirement"]
        if value is None:
            return "No requirement"
        if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and -1 <= value <= 7:
            return str(float(value))
        return "Unavailable"
    except Exception:
        # Optional enrichment must not interrupt delivery or leak API response data.
        print(f"::warning::Signal lookup unavailable for {quote(handle, safe='')}; sending scope alert anyway.", flush=True)
        return "Unavailable"


def format_scope_alert(client, program, messages):
    handle = program["handle"]
    signal = fetch_signal_requirement(client, handle)
    bounty = program.get("offers_bounties")
    program_type = "Bug bounty" if bounty is True else "Non-bounty / VDP" if bounty is False else "Unknown"
    body = "\n\n".join(messages)
    return (f"H1 ScopeWatch — {handle}\n"
            f"Minimum Signal: {signal}\n"
            f"Program type: {program_type}\n\n"
            f"{body}\n\nhttps://hackerone.com/{quote(handle, safe='')}")


def telegram(message):
    token = os.environ["TELEGRAM_BOT_TOKEN"]
    payload = urlencode({"chat_id": os.environ["TELEGRAM_CHAT_ID"], "text": message, "disable_web_page_preview": "true"}).encode()
    for attempt in range(4):
        try:
            req = Request(f"https://api.telegram.org/bot{token}/sendMessage", data=payload)
            with urlopen(req, timeout=30) as response:
                if not json.load(response).get("ok"):
                    raise RuntimeError("Telegram rejected message")
            time.sleep(1.1)
            return
        except HTTPError as e:
            if e.code not in (429, 500, 502, 503, 504) or attempt == 3:
                raise RuntimeError(f"Telegram HTTP {e.code}") from None
            try:
                delay = json.load(e).get("parameters", {}).get("retry_after", 2 ** attempt)
            except Exception:
                delay = 2 ** attempt
            time.sleep(max(2, delay))
        except (URLError, TimeoutError):
            if attempt == 3:
                raise RuntimeError("Telegram network error") from None
            time.sleep(2 ** attempt)


def notification_channel():
    gmail = bool(os.environ.get("GMAIL_ADDRESS"))
    gmail_password = bool(os.environ.get("GMAIL_APP_PASSWORD"))
    telegram_token = bool(os.environ.get("TELEGRAM_BOT_TOKEN"))
    telegram_chat = bool(os.environ.get("TELEGRAM_CHAT_ID"))
    if gmail and gmail_password:
        return "email"
    if gmail or gmail_password:
        raise RuntimeError("Both Gmail secrets are required")
    if telegram_token and telegram_chat:
        return "telegram"
    raise RuntimeError("Configure Gmail or Telegram notification secrets")


def email_alert(message, subject="H1 ScopeWatch — scope update"):
    sender = os.environ["GMAIL_ADDRESS"].strip()
    recipient = os.environ.get("EMAIL_TO", "").strip() or sender
    app_password = os.environ["GMAIL_APP_PASSWORD"].replace(" ", "")
    email = EmailMessage()
    email["From"] = sender
    email["To"] = recipient
    email["Subject"] = subject
    email.set_content(message)
    for attempt in range(3):
        try:
            with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=30,
                                  context=ssl.create_default_context()) as smtp:
                smtp.login(sender, app_password)
                smtp.send_message(email)
            return
        except smtplib.SMTPAuthenticationError:
            raise RuntimeError("Gmail authentication failed; check app password") from None
        except (smtplib.SMTPException, OSError):
            if attempt == 2:
                raise RuntimeError("Gmail delivery failed") from None
            time.sleep(2 ** attempt * 2)


def notify(message, subject="H1 ScopeWatch — scope update"):
    if notification_channel() == "email":
        email_alert(message, subject)
    else:
        # Telegram has a 4096-character message limit.
        for offset in range(0, len(message), 3500):
            telegram(message[offset:offset + 3500])


def save(state):
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, sort_keys=True, separators=(",", ":")))
    tmp.replace(STATE)


def scan_exit_code(total, failed, delivery_failed):
    """Fail on alert delivery errors or when more than 5% of programs fail."""
    return int(delivery_failed > 0 or total <= 0 or failed * 100 > total * 5)


def main():
    for name in ("H1_API_USERNAME", "H1_API_TOKEN"):
        if not os.environ.get(name):
            raise RuntimeError(f"Set GitHub Actions secret {name}")
    channel = notification_channel()
    client = Client()
    if os.environ.get("TEST_ONLY", "").lower() == "true":
        result = client.get(BASE + "programs?" + urlencode({"page[size]": 1}))
        if not isinstance(result.get("data"), list):
            raise RuntimeError("Unexpected HackerOne API response")
        notify("H1 ScopeWatch test successful. HackerOne API authentication and notification delivery checked.", "H1 ScopeWatch — test")
        print(f"API authentication and {channel} delivery test passed.")
        return 0
    state = json.loads(STATE.read_text()) if STATE.exists() else {"initialized": False, "programs": {}}
    programs = [p["attributes"] for p in client.pages("programs") if p["attributes"].get("state") == "public_mode" and p["attributes"].get("submission_state") == "open"]
    if not programs:
        raise RuntimeError("No open public programs returned; refusing to modify state")
    print(f"Open public programs: {len(programs)}", flush=True)
    if not state["initialized"] and "baseline_keys" not in state:
        notify("H1 ScopeWatch: initial public-scope baseline starting. Existing assets will not trigger alerts.", "H1 ScopeWatch — baseline started")
        state["baseline_keys"] = [fingerprint(p["handle"]) for p in programs]
        save(state)
    baseline_keys = set(state.get("baseline_keys", []))
    failed = 0
    delivery_failed = 0
    for program in programs:
        handle = program["handle"]
        # Only hashed public metadata reaches the repository. Private programs never queried.
        key = fingerprint(handle)
        old = state["programs"].get(key)
        stage = "scope fetch"
        try:
            assets = client.pages(f"programs/{quote(handle, safe='')}/structured_scopes", scope=True)
            bounty = program.get("offers_bounties") is True
            current = snapshot(assets)
            messages = []
            if old is None and state["initialized"] and key not in baseline_keys:
                messages.append(f"NEW PUBLIC PROGRAM\nBounties: {'Yes' if bounty else 'No'}\nIn-scope entries: {sum(x['in_scope'] for x in current.values())}")
            elif old is not None and state["initialized"]:
                messages, current = changes(old["scopes"], assets)
                if bounty and not old["bounty"]:
                    messages.insert(0, "PROGRAM NOW OFFERS BOUNTIES")
            if messages:
                stage = "notification delivery"
                notify(format_scope_alert(client, program, messages),
                       f"H1 ScopeWatch — {handle} ({len(messages)} changes)")
            stage = "state save"
            state["programs"][key] = {"bounty": bounty, "scopes": current}
            save(state)
        except (RuntimeError, ValueError, KeyError, TypeError) as exc:
            failed += 1
            if stage == "notification delivery":
                delivery_failed += 1
            if stage == "state save":
                raise
            # Only log safe error details, never credentials or API response bodies.
            detail = str(exc)
            if not (detail.startswith("HackerOne HTTP ") and detail[len("HackerOne HTTP "):].isdigit()):
                detail = type(exc).__name__
            print(f"::warning::{quote(handle, safe='')} — {stage} failed ({detail}); retry on next scan.", flush=True)
            if isinstance(exc, RuntimeError) and str(exc) == "HackerOne HTTP 401":
                raise
    if not state["initialized"] and failed < len(programs):
        notify(f"H1 ScopeWatch active. Baseline completed for {len(programs) - failed}/{len(programs)} open public programs. Unavailable programs will be retried quietly.", "H1 ScopeWatch — baseline complete")
        state["initialized"] = True
        save(state)
    print(f"Completed {len(programs) - failed}/{len(programs)} public programs.", flush=True)
    if failed:
        print(f"::warning::{failed} program(s) incomplete; {delivery_failed} notification delivery failure(s). Previously saved snapshots are retained.", flush=True)
    return scan_exit_code(len(programs), failed, delivery_failed)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"ScopeWatch failed ({type(exc).__name__}). Check secrets and API access.", file=sys.stderr)
        sys.exit(1)
