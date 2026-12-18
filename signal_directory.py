"""Read-only public HackerOne Signal directory. Never save account eligibility."""
import csv
import math
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
from scopewatch import BASE, Client

OUT = Path("signal-directory")
HANDLE = re.compile(r"^[A-Za-z0-9_.-]+$")


class DirectoryClient(Client):
    def __init__(self):
        super().__init__()
        self.last_read = 0.0

    def get(self, url, scope=False):
        time.sleep(max(0, 0.35 - (time.monotonic() - self.last_read)))
        self.last_read = time.monotonic()
        return super().get(url, scope)


def signal_requirement(attributes):
    requirements = attributes.get("submission_requirements")
    if not isinstance(requirements, dict) or "signal_requirement" not in requirements:
        return "Unknown", None
    n = requirements["signal_requirement"]
    if n is None:
        return "No requirement", None
    if isinstance(n, (int, float)) and not isinstance(n, bool) and math.isfinite(n) and -1 <= n <= 7:
        return "Required", float(n)
    return "Unknown", None


def build_row(attributes, detail=None):
    if attributes.get("state") != "public_mode":
        return None
    handle = attributes.get("handle")
    if not isinstance(handle, str) or not HANDLE.fullmatch(handle):
        return None
    if detail is not None and (detail.get("state") != "public_mode" or detail.get("handle") != handle):
        return None
    values = detail if detail is not None else attributes
    status, minimum = signal_requirement(detail or {})
    bounty = values.get("offers_bounties")
    return {"program": str(values.get("name") or handle), "handle": handle,
            "program_type": "Bug bounty" if bounty is True else "Non-bounty / VDP" if bounty is False else "Unknown",
            "submission_state": str(values.get("submission_state") or "unknown"),
            "signal_status": status, "minimum_signal": minimum,
            "url": "https://hackerone.com/" + quote(handle, safe="")}


def sort_key(row):
    rank = {"No requirement": 0, "Required": 1, "Unknown": 2}
    return (rank[row["signal_status"]], row["minimum_signal"] or 0,
            row["program"].casefold(), row["handle"].casefold())


def csv_safe(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def md_safe(value):
    text = " ".join(str(value).split()).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for char in ("\\", "|", "[", "]", "*", "_", chr(96)):
        text = text.replace(char, "\\" + char)
    return text


def detail_attributes(response):
    """Accept both documented JSON:API wrapper and live unwrapped object."""
    if not isinstance(response, dict):
        raise ValueError("Invalid response object")
    resource = response.get("data", response)
    if not isinstance(resource, dict) or not isinstance(resource.get("attributes"), dict):
        raise ValueError("Invalid detail resource")
    return resource["attributes"]


def collect(client):
    rows, seen = [], set()
    total = failed = 0
    for item in client.pages("programs"):
        attributes = item.get("attributes", {})
        initial = build_row(attributes)
        if initial is None or initial["handle"] in seen:
            continue
        handle = initial["handle"]
        seen.add(handle)
        total += 1
        try:
            detail = detail_attributes(client.get(BASE + "programs/" + quote(handle, safe="")))
            row = build_row(attributes, detail)
            if row is not None:
                rows.append(row)
        except (RuntimeError, ValueError, KeyError, TypeError) as exc:
            if str(exc) == "HackerOne HTTP 401":
                raise
            failed += 1
            rows.append(initial)
            reason = str(exc)
            if not (reason.startswith("HackerOne HTTP ") and reason[len("HackerOne HTTP "):].isdigit()):
                reason = type(exc).__name__
            print(f"::warning::Could not verify Signal for public program {quote(handle, safe='')} ({reason}).", flush=True)
    if not rows or all(r["signal_status"] == "Unknown" for r in rows):
        raise RuntimeError("No verified Signal requirements; refusing to replace directory")
    return sorted(rows, key=sort_key), total, failed


def write_directory(rows, total, failed, directory=OUT):
    directory.mkdir(parents=True, exist_ok=True)
    counts = Counter(row["signal_status"] for row in rows)
    groups = Counter(row["minimum_signal"] for row in rows if row["signal_status"] == "Required")
    fields = ["program", "handle", "program_type", "submission_state", "signal_status", "minimum_signal", "url"]
    with (directory / "programs.csv").open("w", encoding="utf-8-sig", newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: csv_safe(row[key]) for key in fields})
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = ["# HackerOne public program Signal directory", "",
             f"Last checked: **{timestamp}**", "",
             f"Public programs listed: **{len(rows)}** · Public candidates: {total} · Detail request failures: {failed}", "",
             "Sorted by minimum Signal (no requirement first; unknown last). Public bug bounty and non-bounty programs returned by the Hacker API, including their submission state. Private programs and personal eligibility are excluded.", "",
             "Signal is only one submission prerequisite. Confirm current scope and program rules on HackerOne.", "",
             "[Download CSV](programs.csv)", "", "## Requirement summary", "",
             "| Minimum Signal | Programs |", "|---|---:|", f"| No requirement | {counts['No requirement']} |"]
    for requirement, count in sorted(groups.items()):
        lines.append(f"| {requirement:.1f} | {count} |")
    lines.extend([f"| Unknown / unavailable | {counts['Unknown']} |", ""])
    last_group = None
    for row in rows:
        group = (row["signal_status"], row["minimum_signal"])
        if group != last_group:
            label = f"Minimum Signal {group[1]:.1f}" if group[0] == "Required" else group[0]
            lines.extend(["", f"## {label}", "", "| Program | Type | Submissions | Minimum Signal |", "|---|---|---|---:|"])
            last_group = group
        minimum = f"{row['minimum_signal']:.1f}" if row["minimum_signal"] is not None else "—"
        lines.append(f"| [{md_safe(row['program'])}]({row['url']}) | {md_safe(row['program_type'])} | {md_safe(row['submission_state'])} | {minimum} |")
    (directory / "README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Directory ready: {len(rows)} public programs; {counts['No requirement']} no requirement, {counts['Required']} required, {counts['Unknown']} unknown.", flush=True)


def main():
    if not os.environ.get("H1_API_USERNAME") or not os.environ.get("H1_API_TOKEN"):
        raise RuntimeError("Missing HackerOne API secrets")
    rows, total, failed = collect(DirectoryClient())
    write_directory(rows, total, failed)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"Signal directory failed ({type(exc).__name__}); previous published directory remains intact.", file=sys.stderr)
        sys.exit(1)
