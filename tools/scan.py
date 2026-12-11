#!/usr/bin/env python3
"""
Domain -> crt.name subdomains -> IIS/ASP.NET header filter -> marker probe.

Pipeline:
  1. targets.txt            domains you are authorized to test
  2. crt.name               subdomains per domain (cached in state/crt/)
  3. header filter          GET https://<sub>/testttt/testtttt.js (and "/")
                            keep hosts where BOTH headers match:
                              Server: Microsoft-IIS...
                              X-Powered-By: ASP.NET
  4. iis-target.txt         only the hosts that passed step 3
  5. tools/nemesiis_probe.py  marker-only NemesIIS detection (no command exec)
  6. runs/<domain>/...      evidence, hits, summary

Detection only: the probe writes a marker and never starts a process.
"""

import http.client
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS_FILE = Path(os.environ.get("TARGETS_FILE", ROOT / "targets.txt"))
PROBE = Path(os.environ.get("NEMESIIS_PROBE", ROOT / "tools" / "nemesiis_probe.py"))

STATE_DIR = ROOT / "state"
RUNS_DIR = ROOT / "runs"
CRT_DIR = STATE_DIR / "crt"
PROGRESS_FILE = STATE_DIR / "progress.json"
CHECKED_FILE = STATE_DIR / "header-checked.txt"
COMPLETED_FILE = STATE_DIR / "completed-domains.txt"
RESTART_MARKER = STATE_DIR / ".restart"
SUMMARY_FILE = RUNS_DIR / "summary.md"
IIS_TARGET_FILE = ROOT / "iis-target.txt"
GLOBAL_VULN_FILE = RUNS_DIR / "VULNERABLE.txt"

CRT_API = os.environ.get("CRT_API", "https://crt.name/v1/search")
BUDGET_SECONDS = int(os.environ.get("RUN_BUDGET_SECONDS", "21000"))
DOMAIN_SLICE = int(os.environ.get("DOMAIN_SLICE", "500"))
HEADER_THREADS = int(os.environ.get("HEADER_THREADS", "50"))
HEADER_TIMEOUT = float(os.environ.get("HEADER_TIMEOUT", "8"))
PROBE_THREADS = os.environ.get("PROBE_THREADS", "12")
CHECKPOINT_SECONDS = int(os.environ.get("CHECKPOINT_SECONDS", "900"))
DRY_RUN = os.environ.get("DRY_RUN", "0") == "1"
GIT_PUSH = os.environ.get("GIT_PUSH", "0") == "1"
ONE_OFF_TARGET = os.environ.get("ONE_OFF_TARGET", "0") == "1"

PROBE_PATHS = [
    p.strip()
    for p in os.environ.get("IIS_PROBE_PATHS", "/testttt/testtttt.js,/").split(",")
    if p.strip()
]

START = time.time()
DEADLINE = START + BUDGET_SECONDS
MIN_DOMAIN_SECONDS = 60
LAST_CHECKPOINT = 0.0

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def run(cmd, **kw):
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def read_lines(path):
    if not Path(path).is_file():
        return []
    out = []
    for line in Path(path).read_text(errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line)
    return out


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text())
    except Exception:
        return default


def atomic_write(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text)
    tmp.replace(path)


def domain_key(domain):
    d = domain.strip().lower()
    d = d.replace("https://", "").replace("http://", "").rstrip("/")
    return d.rstrip(".")


# ---------------------------------------------------------------- crt.name
def crt_name(apex):
    url = f"{CRT_API}?apex={urllib.parse.quote(apex, safe='')}"
    last = None
    for attempt in range(1, 6):
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": "Mozilla/5.0 (compatible; iisniper-scan/2.0)",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
            subs = set()
            for item in payload if isinstance(payload, list) else []:
                sub = (item or {}).get("sub") if isinstance(item, dict) else None
                if not sub:
                    continue
                sub = sub.strip().lower().lstrip("*.").rstrip(".")
                if sub == apex or sub.endswith("." + apex):
                    subs.add(sub)
            subs.add(apex)
            return sorted(subs)
        except Exception as exc:  # noqa: BLE001
            last = exc
            wait = min(30, 2 ** attempt)
            log(f"  crt.name attempt {attempt}/5 failed: {type(exc).__name__}; retry in {wait}s")
            time.sleep(wait)
    raise RuntimeError(f"crt.name lookup failed for {apex}: {last}")


def subdomains_for(domain):
    cache = CRT_DIR / f"{domain}.json"
    if cache.is_file():
        try:
            return json.loads(cache.read_text())
        except Exception:
            pass
    subs = crt_name(domain)
    atomic_write(cache, json.dumps(subs, indent=2))
    return subs


# ---------------------------------------------------------------- header filter
def headers_match(server, x_powered_by):
    server = (server or "").strip().lower()
    xpb = (x_powered_by or "").lower()
    return server.startswith("microsoft-iis") and "asp.net" in xpb


def fetch_headers(host, path, scheme):
    host_idna = host.encode("idna").decode("ascii")
    if scheme == "https":
        conn = http.client.HTTPSConnection(host_idna, 443, timeout=HEADER_TIMEOUT, context=SSL_CTX)
    else:
        conn = http.client.HTTPConnection(host_idna, 80, timeout=HEADER_TIMEOUT)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "User-Agent": "Mozilla/5.0 (compatible; iisniper-scan/2.0)",
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        headers = {k.lower(): (v or "") for k, v in resp.getheaders()}
        status = resp.status
        resp.close()
        return status, headers
    finally:
        conn.close()


def check_host(host):
    """Try each probe path over https, then http. First header match wins."""
    server = ""
    xpb = ""
    for path in PROBE_PATHS:
        for scheme in ("https", "http"):
            try:
                status, headers = fetch_headers(host, path, scheme)
            except Exception:  # noqa: BLE001
                continue
            server = headers.get("server", "")
            xpb = headers.get("x-powered-by", "")
            if headers_match(server, xpb):
                return {
                    "host": host,
                    "url": f"{scheme}://{host}",
                    "matched": True,
                    "server": server,
                    "x_powered_by": xpb,
                    "status": status,
                    "path": path,
                }
    return {"host": host, "matched": False, "server": server, "x_powered_by": xpb}


def filter_batch(hosts, deadline):
    results = []
    if not hosts:
        return results
    workers = min(HEADER_THREADS, len(hosts))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(check_host, h): h for h in hosts}
        for fut in as_completed(futs):
            if time.time() >= deadline - 20:
                for f in futs:
                    f.cancel()
                break
            try:
                results.append(fut.result())
            except Exception:  # noqa: BLE001
                continue
    return results


# ---------------------------------------------------------------- state
def load_checked():
    return set(read_lines(CHECKED_FILE))


def append_checked(hosts):
    if not hosts:
        return
    CHECKED_FILE.parent.mkdir(parents=True, exist_ok=True)
    with CHECKED_FILE.open("a") as fh:
        for h in hosts:
            fh.write(h + "\n")


def domain_iis_file(domain):
    return RUNS_DIR / domain / "iis-target.txt"


def merge_iis_targets(domain, urls):
    """Update both runs/<domain>/iis-target.txt and the global iis-target.txt."""
    if not urls:
        return
    per_domain = set(read_lines(domain_iis_file(domain)))
    per_domain.update(urls)
    atomic_write(domain_iis_file(domain), "\n".join(sorted(per_domain)) + "\n")

    global_set = set(read_lines(IIS_TARGET_FILE))
    global_set.update(urls)
    atomic_write(IIS_TARGET_FILE, "\n".join(sorted(global_set)) + "\n")


def probe_targets_seen(path):
    seen = set()
    if not Path(path).is_file():
        return seen
    for line in Path(path).read_text(errors="ignore").splitlines():
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = (row.get("target") or "").rstrip("/")
        if url:
            seen.add(url)
    return seen


# ---------------------------------------------------------------- probe
def run_probe(hosts, domain, deadline):
    if DRY_RUN:
        log(f"  DRY_RUN: would probe {len(hosts)} IIS host(s)")
        return 0

    run_dir = RUNS_DIR / domain
    list_path = run_dir / "probe-targets.txt"
    jsonl_path = run_dir / "probe.jsonl"
    summary_path = run_dir / "probe-summary.md"
    log_path = run_dir / "probe.log"
    atomic_write(list_path, "\n".join(hosts) + "\n")

    cmd = [
        sys.executable,
        str(PROBE),
        "-l", str(list_path),
        "--turbo",
        "--threads", str(PROBE_THREADS),
        "--jsonl", str(jsonl_path),
        "--summary", str(summary_path),
    ]
    timeout = max(60, min(deadline - time.time(), 3600))
    log(f"  probe: {len(hosts)} host(s), {PROBE_THREADS} workers, timeout {int(timeout)}s")
    with log_path.open("a") as err:
        try:
            proc = subprocess.run(
                cmd,
                text=True,
                stdout=subprocess.DEVNULL,
                stderr=err,
                timeout=timeout,
            )
            return proc.returncode
        except subprocess.TimeoutExpired:
            log("  probe hit the time limit; results so far are kept")
            return 124


def update_vulnerable(domain):
    run_dir = RUNS_DIR / domain
    latest = {}
    jsonl_path = run_dir / "probe.jsonl"
    if jsonl_path.is_file():
        for line in jsonl_path.read_text(errors="ignore").splitlines():
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = (row.get("target") or "").rstrip("/")
            if url:
                latest[url] = row

    lines = []
    for url, row in latest.items():
        if not row.get("confirmed"):
            continue
        hit = row.get("hit") or {}
        detail = ", ".join(
            str(x) for x in (
                hit.get("marker_location"),
                hit.get("variant"),
                (hit.get("winsxs") or "").split("/Windows/")[-1][:60],
            ) if x
        )
        lines.append(f"{url}  ({detail})")

    atomic_write(run_dir / "vulnerable.txt", "\n".join(sorted(lines)) + ("\n" if lines else ""))
    return lines


# ---------------------------------------------------------------- domain
def scan_domain(domain, progress, checked):
    run_dir = RUNS_DIR / domain
    run_dir.mkdir(parents=True, exist_ok=True)

    if not (run_dir / "subdomains.txt").is_file():
        log(f"  crt.name: resolving {domain}")
        subs = subdomains_for(domain)
        atomic_write(run_dir / "subdomains.txt", "\n".join(subs) + "\n")
        log(f"  crt.name: {len(subs)} unique subdomain(s)")
        git_checkpoint(domain, f"{len(subs)} subdomains")

    subs = read_lines(run_dir / "subdomains.txt")
    # check_host() takes a bare hostname; checked state is keyed as https://<host>.
    todo = [s for s in subs if f"https://{s}" not in checked]
    slice_hosts = todo[:DOMAIN_SLICE]

    log(f"  hosts: {len(subs)} total, {len(todo)} unchecked; this pass {len(slice_hosts)}")

    if slice_hosts:
        results = filter_batch(slice_hosts, DEADLINE)
        matched = [r["url"] for r in results if r.get("matched")]
        done_hosts = [r["host"] for r in results]
        append_checked(done_hosts)
        checked.update(f"https://{h}" for h in done_hosts)
        merge_iis_targets(domain, matched)
        log(f"  header filter: {len(results)} checked, {len(matched)} IIS+ASP.NET match(es)")
        git_checkpoint(domain, f"{len(results)} header checks, {len(matched)} IIS")

    per_domain = read_lines(domain_iis_file(domain))
    seen = probe_targets_seen(run_dir / "probe.jsonl")
    new_targets = [u for u in per_domain if u.rstrip("/") not in seen]
    if new_targets and not DRY_RUN:
        run_probe(new_targets, domain, DEADLINE)

    hits = update_vulnerable(domain)
    header_remaining = len(todo) - len(slice_hosts)
    probed = probe_targets_seen(run_dir / "probe.jsonl")
    probe_remaining = len([u for u in per_domain if u.rstrip("/") not in probed])

    status = "done" if header_remaining == 0 and probe_remaining == 0 else "partial"
    progress[domain].update({
        "status": status,
        "subdomains": len(subs),
        "iis": len(per_domain),
        "findings": len(hits),
        "checked": len(subs) - header_remaining,
        "updated": int(time.time()),
    })
    if status == "done":
        progress[domain]["finished"] = int(time.time())
    atomic_write(PROGRESS_FILE, json.dumps(progress, indent=2, sort_keys=True))
    log(f"  {status}: {len(per_domain)} IIS host(s), {len(hits)} finding(s)")
    return status


# ---------------------------------------------------------------- git
def git_checkpoint(domain, message):
    global LAST_CHECKPOINT
    if not GIT_PUSH:
        return
    if time.time() - LAST_CHECKPOINT < CHECKPOINT_SECONDS:
        return
    LAST_CHECKPOINT = time.time()
    try:
        run(["git", "add", "-A", "state", "runs", "iis-target.txt"])
        staged = run(["git", "diff", "--cached", "--name-only"])
        if not staged.stdout.strip():
            return
        run(["git", "commit", "-m", f"scan: {domain} - {message}"])
        branch = os.environ.get("GITHUB_REF_NAME", "main")
        run(["git", "pull", "--rebase", "--autostash", "origin", branch])
        push = run(["git", "push", "origin", f"HEAD:{branch}"])
        if push.returncode != 0:
            log(f"  git push failed: {(push.stderr or '').strip()[:300]}")
        else:
            log("  checkpoint committed")
    except Exception as exc:  # noqa: BLE001
        log(f"  git checkpoint error: {type(exc).__name__}: {exc}")


# ---------------------------------------------------------------- prune
def prune_targets():
    """Remove domains whose scan status is done. Used before scheduled runs."""
    progress = load_json(PROGRESS_FILE, {})
    domains = [domain_key(x) for x in read_lines(TARGETS_FILE)]
    done, keep = [], []
    for d in domains:
        if not d:
            continue
        if progress.get(d, {}).get("status") == "done":
            done.append(d)
        else:
            keep.append(d)

    if not done:
        log(f"prune: nothing to remove ({len(keep)} active domain(s))")
        return 0

    previous = set(read_lines(COMPLETED_FILE))
    previous.update(done)
    atomic_write(COMPLETED_FILE, "\n".join(sorted(previous)) + "\n")
    atomic_write(TARGETS_FILE, "\n".join(keep) + ("\n" if keep else ""))
    log(f"prune: removed {len(done)} completed domain(s); {len(keep)} remain")
    return len(done)


# ---------------------------------------------------------------- summary
def write_summary(progress):
    rows = [
        "# IISniper scan summary",
        "",
        f"Updated: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
        "",
        "| Domain | Subdomains | IIS hosts | Checked | Findings | Status |",
        "|---|---|---|---|---|---|",
    ]
    total_hits = 0
    pending = 0
    shown = 0
    for domain in sorted(progress):
        st = progress.get(domain, {})
        if st.get("status") == "pending" and not st.get("subdomains"):
            pending += 1
            continue
        hits = int(st.get("findings", 0) or 0)
        total_hits += hits
        if st.get("status") != "done":
            pending += 1
        rows.append(
            f"| {domain} | {st.get('subdomains', '-')} | {st.get('iis', 0)} | "
            f"{st.get('checked', 0)} | {hits} | {st.get('status', 'pending')} |"
        )
        shown += 1

    rows += ["", f"**Total findings:** {total_hits}", f"**Domains listed:** {shown}",
             f"**Domains pending:** {pending}", ""]

    vuln_lines = []
    for domain_dir in sorted(RUNS_DIR.iterdir()) if RUNS_DIR.is_dir() else []:
        if not domain_dir.is_dir():
            continue
        for line in read_lines(domain_dir / "vulnerable.txt"):
            vuln_lines.append(f"{line}  [{domain_dir.name}]")

    if vuln_lines:
        rows += ["## Vulnerable hosts", ""] + [f"- {v}" for v in sorted(set(vuln_lines))] + [""]

    atomic_write(SUMMARY_FILE, "\n".join(rows))
    atomic_write(GLOBAL_VULN_FILE, "\n".join(sorted(set(vuln_lines))) + ("\n" if vuln_lines else ""))
    return total_hits, pending


# ---------------------------------------------------------------- main
def main():
    STATE_DIR.mkdir(exist_ok=True)
    RUNS_DIR.mkdir(exist_ok=True)
    CRT_DIR.mkdir(parents=True, exist_ok=True)

    if "--prune-targets" in sys.argv[1:]:
        return 0 if prune_targets() >= 0 else 1

    if not PROBE.is_file():
        log(f"error: {PROBE} not found")
        return 1

    domains = []
    seen = set()
    for raw in read_lines(TARGETS_FILE):
        d = domain_key(raw)
        if not d or d in seen:
            continue
        if "/" in d or " " in d:
            log(f"skip invalid target: {raw}")
            continue
        seen.add(d)
        domains.append(d)

    if not domains:
        log("targets.txt has no active domains; nothing to do.")
        RESTART_MARKER.unlink(missing_ok=True)
        write_summary(load_json(PROGRESS_FILE, {}))
        return 0

    log(f"targets: {len(domains)} domain(s), budget {BUDGET_SECONDS}s, slice {DOMAIN_SLICE}")
    progress = load_json(PROGRESS_FILE, {})
    for d in domains:
        progress.setdefault(d, {"status": "pending"})

    checked = load_checked()
    log(f"header-checked hosts in state: {len(checked)}")

    for d in domains:
        if progress[d].get("status") == "done":
            log(f"  {d} already done; skipping (reset or remove its progress entry to redo)")
            continue
        if time.time() >= DEADLINE - MIN_DOMAIN_SECONDS:
            log(f"budget exhausted before {d}; leaving it for the next run")
            break

        progress[d]["status"] = "running"
        progress[d]["started"] = int(time.time())
        atomic_write(PROGRESS_FILE, json.dumps(progress, indent=2, sort_keys=True))
        log(f"domain: {d}")

        try:
            scan_domain(d, progress, checked)
        except Exception as exc:  # noqa: BLE001
            progress[d].update({"status": "error", "error": f"{type(exc).__name__}: {exc}"})
            atomic_write(PROGRESS_FILE, json.dumps(progress, indent=2, sort_keys=True))
            log(f"  error: {type(exc).__name__}: {exc}")

    total_hits, pending = write_summary(progress)
    log(f"summary: {total_hits} finding(s), {pending} domain(s) pending")

    unfinished = [d for d in domains if progress.get(d, {}).get("status") != "done"]
    if ONE_OFF_TARGET:
        # A one-off run must not overwrite the global continuation marker.
        log("one-off target run; leaving state/.restart untouched")
    elif unfinished:
        atomic_write(RESTART_MARKER, "\n".join(unfinished) + "\n")
        log(f"restart requested for {len(unfinished)} domain(s)")
    else:
        RESTART_MARKER.unlink(missing_ok=True)
        log("all domains complete; no restart needed")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
