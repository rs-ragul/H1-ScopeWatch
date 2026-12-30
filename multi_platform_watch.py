"""Read-only scope/program monitor for YesWeHack, Bugcrowd and Intigriti."""
import csv, hashlib, json, os, sys, time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, quote
from urllib.request import Request, urlopen
from scopewatch import notify

STATE = Path("multi_platform_state.json")
OUT = Path("platform-directory")
YWH = "https://apps.yeswehack.com"
BC_US = "https://hacker-api.bugcrowd.com"
BC_EU = "https://hacker-api.eu.bugcrowd.net"
INTI = "https://api.intigriti.com/external/researcher"
PENDING_NOTIFICATIONS = {}


def fp(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()).hexdigest()


def attrs(item):
    if not isinstance(item, dict): return {}
    return item.get("attributes") if isinstance(item.get("attributes"), dict) else item


def items(payload):
    if isinstance(payload, list): return payload
    if isinstance(payload, dict):
        for key in ("items", "records", "data", "programs", "engagements"):
            if isinstance(payload.get(key), list): return payload[key]
    raise RuntimeError("Unexpected API list response")


def get_json(base, path, headers=None, params=None):
    url = base.rstrip("/") + "/" + path.lstrip("/")
    if params: url += "?" + urlencode(params, doseq=True)
    h = {"Accept": "application/json", "User-Agent": "H1-ScopeWatch/2.0"}
    h.update(headers or {})
    for attempt in range(4):
        try:
            with urlopen(Request(url, headers=h), timeout=25) as r: data = json.load(r)
            if not isinstance(data, (dict, list)): raise RuntimeError("Unexpected API response")
            time.sleep(0.25)
            return data
        except HTTPError as e:
            retry = e.headers.get("Retry-After", "")
            retryable = e.code in (429, 500, 502, 503, 504) or (e.code == 403 and retry.isdigit())
            if not retryable or attempt == 3:
                raise RuntimeError(f"HTTP {e.code} at {path}") from None
            time.sleep(max(2 ** attempt, int(retry) if retry.isdigit() else 0))
        except (URLError, TimeoutError, json.JSONDecodeError):
            if attempt == 3: raise RuntimeError("Network/JSON error") from None
            time.sleep(2 ** attempt)


def ywh_headers():
    names = ("YESWEHACK_CLIENT_ID", "YESWEHACK_CLIENT_SECRET", "YESWEHACK_REFRESH_TOKEN", "YESWEHACK_REDIRECT_URI", "YESWEHACK_APP_HEADER_NAME", "YESWEHACK_APP_HEADER_VALUE")
    missing = [n for n in names if not os.environ.get(n)]
    if missing: raise RuntimeError("Missing YesWeHack API-app secrets: " + ", ".join(missing))
    body = urlencode({"client_id": os.environ[names[0]], "client_secret": os.environ[names[1]], "refresh_token": os.environ[names[2]], "grant_type": "refresh_token", "redirect_uri": os.environ[names[3]]}).encode()
    req = Request(YWH + "/oauth/v2/token", data=body, headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urlopen(req, timeout=25) as r: token = json.load(r)
    except HTTPError as e: raise RuntimeError(f"OAuth refresh HTTP {e.code}") from None
    except (URLError, TimeoutError, json.JSONDecodeError): raise RuntimeError("OAuth refresh failed") from None
    access = token.get("access_token") if isinstance(token, dict) else None
    if not isinstance(access, str) or not access: raise RuntimeError("No YesWeHack access token in OAuth response")
    rotated = token.get("refresh_token")
    if rotated and rotated != os.environ[names[2]]: raise RuntimeError("YesWeHack rotated the refresh token; update YESWEHACK_REFRESH_TOKEN in GitHub Secrets")
    hn, hv = os.environ[names[4]].strip(), os.environ[names[5]].strip()
    if not hn or any(c in hn for c in "\r\n:") or "\r" in hv or "\n" in hv: raise RuntimeError("Invalid YesWeHack app header")
    return {"Authorization": "Bearer " + access, hn: hv}


def send(platform, name, url, lines, note=""):
    # Queue changes and send one digest per platform after all adapters finish.
    PENDING_NOTIFICATIONS.setdefault(platform, []).append({
        "name": name, "url": url, "lines": list(lines), "note": note
    })


def flush_notifications():
    delivered = 0
    for platform, entries in PENDING_NOTIFICATIONS.items():
        chunks = [f"ScopeWatch — {platform} — {len(entries)} update(s)"]
        for entry in entries:
            chunks.append(entry["name"])
            if entry["note"]:
                chunks.append(entry["note"])
            chunks.extend(entry["lines"])
            chunks.append(entry["url"])
        notify("\n\n".join(chunks), f"ScopeWatch — {platform} — {len(entries)} update(s)")
        delivered += len(entries)
    PENDING_NOTIFICATIONS.clear()
    return delivered


def url_for(platform, slug):
    slug = quote(str(slug), safe="")
    return {"YesWeHack": f"https://yeswehack.com/programs/{slug}", "Bugcrowd": f"https://bugcrowd.com/engagements/{slug}", "Intigriti": f"https://app.intigriti.com/researcher/programs/{slug}"}[platform]


def ywh_cost(v):
    return f"{v} credits" if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else "Not exposed / not applicable"


def run_ywh(state):
    h = ywh_headers(); data = []; page = 1; pages = 1
    while page <= pages:
        p = get_json(YWH, "/programs", h, {"page": page, "resultsPerPage": 100})
        data += items(p); pages = int(p.get("nb_pages", page)); page += 1
    data = [x for x in data if attrs(x).get("public") is True and not attrs(x).get("disabled") and not attrs(x).get("archived") and not attrs(x).get("demo")]
    store = state["platforms"].setdefault("yeswehack", {}); initialized = store.get("_initialized", False)
    rows = []; errors = alerts = 0
    for x in data:
        p = attrs(x); slug = p.get("slug") or p.get("pid") or p.get("public_id")
        if not slug: continue
        k = str(slug); name = str(p.get("title") or k); cost = p.get("report_submission_cost")
        meta = {z: p.get(z) for z in ("title", "type", "status", "public", "disabled", "archived", "bounty", "report_submission_cost", "last_update_at", "last_updated_at", "scopes_count")}
        old = store.get(k); old = old if isinstance(old, dict) else None
        marker = any(p.get(z) is not None for z in ("last_update_at", "last_updated_at", "updated_at"))
        check = old is None or old.get("meta") != fp(meta) or old.get("detail") is None
        detail = old.get("detail") if old else None; ok = not check
        if check:
            try:
                d = get_json(YWH, "/programs/" + quote(k, safe=""), h)
                d = attrs(d.get("data")) if isinstance(d, dict) and isinstance(d.get("data"), dict) else d
                detail = fp({z: d.get(z) for z in ("scopes", "out_of_scope", "qualifying_vulnerability", "non_qualifying_vulnerability", "rules") if z in d}); ok = True
            except (RuntimeError, ValueError, TypeError, KeyError): errors += 1
        link = url_for("YesWeHack", k); rows.append({"platform":"YesWeHack", "program":name, "slug":k, "type":p.get("type",""), "status":p.get("status",""), "cost":cost if isinstance(cost,int) and not isinstance(cost,bool) else "", "requirement":"Submission cost: " + ywh_cost(cost), "url":link})
        if old and old.get("detail") is not None and ok and (old.get("meta") != fp(meta) or old.get("detail") != detail):
            messages=[]
            if old.get("cost") != cost: messages.append(f"SUBMISSION COST CHANGED\nPrevious: {ywh_cost(old.get('cost'))}\nCurrent: {ywh_cost(cost)}")
            if old.get("detail") != detail: messages.append("PROGRAM SCOPE / RULES CHANGED")
            if not messages: messages.append("PROGRAM DETAILS CHANGED")
            send("YesWeHack", name, link, messages, "Submission cost: " + ywh_cost(cost))
            alerts += 1
        elif not old and initialized:
            send("YesWeHack", name, link, ["NEW PUBLIC PROGRAM AVAILABLE"], "Submission cost: " + ywh_cost(cost)); alerts += 1
        store[k] = {"meta": fp(meta) if ok or not old else old.get("meta"), "detail": detail, "cost": cost}
        state_save(state)
    store["_initialized"] = True; state_save(state)
    return rows, errors, alerts


def state_save(state):
    tmp = STATE.with_suffix(".tmp"); tmp.write_text(json.dumps(state, sort_keys=True, separators=(",", ":")), encoding="utf-8"); tmp.replace(STATE)


def bc_base():
    v = os.environ.get("BUGCROWD_API_URL", "").strip() or BC_US
    if v not in (BC_US, BC_EU): raise RuntimeError("BUGCROWD_API_URL must be the official US or EU API URL")
    return v


BC_LAST_REQUEST = 0.0

def bugcrowd_json(base, path, headers=None, params=None):
    global BC_LAST_REQUEST
    wait = 1.05 - (time.monotonic() - BC_LAST_REQUEST)
    if wait > 0: time.sleep(wait)
    BC_LAST_REQUEST = time.monotonic()
    return get_json(base, path, headers, params)

def stable_scope(scope):
    if not isinstance(scope, dict): raise RuntimeError('Unexpected Bugcrowd scope response')
    result = {}
    for key in ('in_scope', 'out_of_scope', 'vrt_exclusions'):
        if key not in scope: raise RuntimeError('Bugcrowd scope response missing field: ' + key)
        value = scope[key]
        if not isinstance(value, list): raise RuntimeError('Unexpected Bugcrowd scope field: ' + key)
        result[key] = sorted(value, key=lambda item: json.dumps(item, sort_keys=True, separators=(',', ':'), ensure_ascii=False, default=str))
    return result

def run_bugcrowd(state, token):
    base = bc_base(); h = {'Authorization': token}; data = []; offset = 0
    while True:
        p = bugcrowd_json(base, '/v1/engagements', h, {'limit': 100, 'offset': offset})
        batch = items(p); data += batch
        if not p.get('pagination', {}).get('has_more') or not batch: break
        offset += len(batch)
    store = state['platforms'].setdefault('bugcrowd', {}); initialized = store.get('_initialized', False)
    rows = []; errors = alerts = 0
    for x in data:
        a = attrs(x); ident = x.get('id') or a.get('id') or a.get('slug')
        if ident is None: continue
        k = str(ident); slug = a.get('slug') or a.get('code') or k
        name = str(a.get('name') or a.get('title') or a.get('program_name') or k)
        old = store.get(k); old = old if isinstance(old, dict) else None
        ok = False; scope_hash = None
        try:
            scope = bugcrowd_json(base, '/v1/engagements/' + quote(k, safe='') + '/scope', h)
            scope_hash = fp(stable_scope(scope)); ok = True
        except (RuntimeError, ValueError, TypeError, KeyError) as exc:
            errors += 1
            detail = str(exc) if isinstance(exc, RuntimeError) and str(exc).startswith('HTTP ') else type(exc).__name__
            print('::warning::Bugcrowd scope fetch failed for ' + quote(str(slug), safe='') + ' (' + detail + ').', flush=True)
        link = url_for('Bugcrowd', slug)
        rows.append({'platform':'Bugcrowd','program':name,'slug':str(slug),'type':a.get('type','Engagement'),'status':a.get('status',a.get('state','')),'cost':'','requirement':'No per-program Signal threshold exposed by Hacker API','url':link})
        comparable = old is not None and old.get('scope_schema') == 1 and old.get('scope_hash')
        if ok and comparable and old.get('scope_hash') != scope_hash:
            send('Bugcrowd', name, link, ['BUGCROWD SCOPE CHANGED'], 'Review in-scope targets, exclusions and VRT rules.'); alerts += 1
        elif not old and initialized and ok:
            send('Bugcrowd', name, link, ['NEW ENGAGEMENT AVAILABLE']); alerts += 1
        if ok: store[k] = {'scope_schema':1,'scope_hash':scope_hash}
        elif old is None: store[k] = {'scope_schema':1,'scope_hash':None}
        state_save(state)
    store['_initialized'] = True; state_save(state)
    return rows, errors, alerts

def inti_changed(token):
    h={"Authorization":"Bearer "+token}
    for path in ("/v1/programs/activities","/v1/program-activities"):
        try: p=get_json(INTI,path,h,{"limit":100,"offset":0}); break
        except RuntimeError as e:
            if str(e)!="HTTP 404": raise
    else: return set()
    result=set()
    for e in items(p):
        if not isinstance(e,dict): continue
        pr=e.get("program") if isinstance(e.get("program"),dict) else {}
        ident=e.get("programId") or e.get("program_id") or pr.get("id")
        if ident is not None: result.add(str(ident))
    return result


def run_intigriti(state, token):
    h = {'Authorization': 'Bearer ' + token}
    data = []; offset = 0; limit = 50
    while True:
        page = get_json(INTI, '/v1/programs', h, {'limit': limit, 'offset': offset})
        batch = items(page); data.extend(batch)
        max_count = int(page.get('max_count', offset + len(batch)))
        if not batch or len(batch) < limit or offset + len(batch) >= max_count: break
        offset += len(batch)
    try: changed = inti_changed(token)
    except (RuntimeError, ValueError, TypeError, KeyError): changed = set()
    store = state['platforms'].setdefault('intigriti', {}); initialized = store.get('_initialized', False)
    rows = []; errors = alerts = 0
    for x in data:
        a = attrs(x); ident = x.get('id') or a.get('id') or a.get('programId')
        if ident is None: continue
        k = str(ident); slug = a.get('handle') or a.get('slug') or k
        name = str(a.get('name') or a.get('companyName') or a.get('programName') or slug)
        meta = {z: a.get(z) for z in ('handle','name','following','min_bounty','max_bounty','confidentiality_level','status','type','industry')}
        old = store.get(k); old = old if isinstance(old, dict) else None
        meta_hash = fp(meta)
        # Once a detail endpoint returns 403, retain list-level metadata and stop
        # retrying an endpoint the token is not permitted to access.
        detail_forbidden = bool(old and old.get('detail') == 'forbidden')
        check = old is None or old.get('meta') != meta_hash or (k in changed and not detail_forbidden)
        detail = old.get('detail') if old else None; detail_ok = not check
        if check:
            try:
                detail = fp(get_json(INTI, '/v1/programs/' + quote(k, safe=''), h)); detail_ok = True
            except (RuntimeError, ValueError, TypeError, KeyError) as exc:
                message = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
                if message.startswith('HTTP 403 '):
                    detail = 'forbidden'; detail_ok = True
                    print('::notice::Intigriti detail endpoint denied for ' + quote(str(slug), safe='') + '; tracking list metadata only.', flush=True)
                else:
                    errors += 1
                    print('::warning::Intigriti program detail failed for ' + quote(str(slug), safe='') + ' (' + (message if message.startswith('HTTP ') else type(exc).__name__) + ').', flush=True)
        link = url_for('Intigriti', slug)
        type_value = a.get('type', ''); status_value = a.get('status', '')
        if isinstance(type_value, dict): type_value = type_value.get('value', type_value.get('id', ''))
        if isinstance(status_value, dict): status_value = status_value.get('value', status_value.get('id', ''))
        rows.append({'platform':'Intigriti','program':name,'slug':str(slug),'type':type_value,'status':status_value,'cost':'','requirement':'Check program bounty tiers and rules of engagement','url':link})
        meta_changed = bool(old and old.get('meta') not in (None, meta_hash))
        detail_changed = bool(old and detail_ok and old.get('detail') not in (None, 'forbidden') and detail not in (None, 'forbidden') and old.get('detail') != detail)
        if meta_changed or detail_changed:
            send('Intigriti', name, link, ['PROGRAM SCOPE / RULES / DETAILS CHANGED']); alerts += 1
        elif old is None and initialized:
            send('Intigriti', name, link, ['NEW PROGRAM AVAILABLE']); alerts += 1
        if detail_ok: store[k] = {'meta':meta_hash,'detail':detail}
        elif old is None: store[k] = {'meta':None,'detail':None}
        state_save(state)
    store['_initialized'] = True; state_save(state)
    return rows, errors, alerts
def write_directory(rows):
    OUT.mkdir(parents=True,exist_ok=True); fields=["platform","program","slug","type","status","cost","requirement","url"]
    rows.sort(key=lambda r:(r["platform"],r["cost"] if isinstance(r["cost"],int) else 10**9,str(r["program"]).casefold()))
    with (OUT/"programs.csv").open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)
    lines=["# Multi-platform program directory","",f"Last checked: **{datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}**","",f"Accessible programs: **{len(rows)}**","","Only programs returned by your authenticated researcher APIs are listed; this is not a guarantee of every platform program.","","- **YesWeHack:** submission credits (report_submission_cost), lowest cost first.","- **Bugcrowd:** accessible engagements; no documented per-program minimum Signal threshold.","- **Intigriti:** accessible programs and activity; no documented HackerOne-style minimum Signal threshold.","- **HackerOne:** see the existing [Signal directory](../signal-directory/README.md).","","[Download CSV](programs.csv)","","| Platform | Program | Type | Status | Cost / requirement |","|---|---|---|---|---|"]
    for r in rows:
        n=str(r["program"]).replace("|","\\|"); req=str(r["requirement"]).replace("|","\\|")
        lines.append(f"| {r['platform']} | [{n}]({r['url']}) | {r['type']} | {r['status']} | {req} |")
    (OUT/"README.md").write_text("\n".join(lines)+"\n",encoding="utf-8")


def main():
    state=json.loads(STATE.read_text()) if STATE.exists() else {"version":1,"platforms":{}}
    state.setdefault("platforms",{}); rows=[]; configured=errors=alerts=0
    PENDING_NOTIFICATIONS.clear()
    adapters=[("YESWEHACK_REFRESH_TOKEN","YesWeHack",lambda t:run_ywh(state)),("BUGCROWD_API_TOKEN","Bugcrowd",lambda t:run_bugcrowd(state,t)),("INTIGRITI_API_TOKEN","Intigriti",lambda t:run_intigriti(state,t))]
    for secret,label,run in adapters:
        token=os.environ.get(secret,"").strip()
        if not token: print(f"{label}: skipped; {secret} not configured."); continue
        configured+=1
        try:
            result,failed,sent=run(token); rows+=result; errors+=failed; alerts+=sent
            print(f"{label}: {len(result)} accessible programs, {failed} detail errors, {sent} alerts.")
        except Exception as e:
            errors += 1
            safe = str(e) if isinstance(e, RuntimeError) and (str(e).startswith("HTTP ") or str(e).startswith("OAuth refresh HTTP ")) else type(e).__name__
            print(f"::warning::{label} failed ({safe}); other platforms continue.", flush=True)
    if not configured: print("No platform API secrets configured; nothing to do."); return 0
    delivery_failed = False
    if PENDING_NOTIFICATIONS:
        try: flush_notifications()
        except Exception as e:
            errors += 1; delivery_failed = True
            print(f"::error::Notification digest delivery failed ({type(e).__name__}).")
    if rows: write_directory(rows)
    print(f"Scan complete: {len(rows)} programs, {alerts} alerts, {errors} errors.")
    successful = {r.get("platform") for r in rows}
    return 1 if delivery_failed or not successful else 0


if __name__=="__main__":
    try: sys.exit(main())
    except Exception as e:
        print(f"Multi-platform ScopeWatch failed ({type(e).__name__}).",file=sys.stderr); sys.exit(1)
