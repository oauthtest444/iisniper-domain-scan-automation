#!/usr/bin/env python3
"""
Domain -> crt.name subdomains -> IISniper detection pipeline.

Detection only: IISniper is always invoked with the marker checks
(--body/--raw), never with --cmd or --shell.

GitHub Actions friendly: runs inside a wall-clock budget, checkpoints after
every chunk, and leaves state/.restart behind when work remains.
"""

import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS_FILE = Path(os.environ.get("TARGETS_FILE", ROOT / "targets.txt"))
IISNIPER = Path(os.environ.get("IISNIPER", ROOT / "vendor/IISniper/iisniper.py"))
STATE_DIR = ROOT / "state"
RUNS_DIR = ROOT / "runs"
PROGRESS_FILE = STATE_DIR / "progress.json"
SCANNED_HOSTS_FILE = STATE_DIR / "scanned-hosts.txt"
RESTART_MARKER = STATE_DIR / ".restart"
SUMMARY_FILE = RUNS_DIR / "summary.md"

CRT_API = os.environ.get("CRT_API", "https://crt.name/v1/search")
BUDGET_SECONDS = int(os.environ.get("RUN_BUDGET_SECONDS", "21000"))
CHUNK_SIZE = int(os.environ.get("IISNIPER_CHUNK", "60"))
THREADS = os.environ.get("IISNIPER_THREADS", "30")
REQ_TIMEOUT = os.environ.get("IISNIPER_TIMEOUT", "10")
IIS_ONLY = os.environ.get("IISNIPER_IIS_ONLY", "1") == "1"
GIT_PUSH = os.environ.get("GIT_PUSH", "0") == "1"
DRY_RUN = os.environ.get("DRY_RUN", "0") == "1"

START = time.time()
DEADLINE = START + BUDGET_SECONDS
MIN_DOMAIN_SECONDS = max(20, min(int(os.environ.get("MIN_DOMAIN_SECONDS", "180")), BUDGET_SECONDS // 10))


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def run(cmd, **kw):
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def read_lines(path):
    if not path.is_file():
        return []
    out = []
    for line in path.read_text(errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line)
    return out


def load_json(path, default):
    try:
        return json.loads(path.read_text())
    except Exception:
        return default


def atomic_write(path, text):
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
            headers={"Accept": "application/json", "User-Agent": "Mozilla/5.0 (compatible; iisniper-scan/1.0)"},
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
    cache = STATE_DIR / "crt" / f"{domain}.json"
    if cache.is_file():
        try:
            return json.loads(cache.read_text())
        except Exception:
            pass
    subs = crt_name(domain)
    atomic_write(cache, json.dumps(subs, indent=2))
    return subs


# ---------------------------------------------------------------- state
def load_scanned_hosts():
    return set(read_lines(SCANNED_HOSTS_FILE))


def save_scanned_hosts(hosts):
    if DRY_RUN:
        return
    atomic_write(SCANNED_HOSTS_FILE, "\n".join(sorted(hosts)) + "\n")


def parse_jsonl(path, offset=0):
    rows = []
    if not path.is_file():
        return rows, offset
    with path.open("r", errors="ignore") as fh:
        fh.seek(offset)
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return rows, fh.tell()


# ---------------------------------------------------------------- scanner
def iisniper_chunk(hosts, jsonl_path, log_path, vuln_path, time_left):
    if DRY_RUN:
        log(f"  DRY_RUN: would scan {len(hosts)} hosts")
        return 0

    cmd = [
        sys.executable, str(IISNIPER),
        "--pipeline",
        "--body",
        "--raw",
        "--json",
        "--threads", THREADS,
        "--timeout", REQ_TIMEOUT,
    ]
    if IIS_ONLY:
        cmd.append("--iis-only")
    if vuln_path:
        cmd += ["-o", str(vuln_path)]

    if any(flag in cmd for flag in ("--cmd", "--shell")):
        raise RuntimeError("refusing to run with command-execution flags")

    timeout = max(60, min(time_left, 3600))
    log(f"  iisniper: {len(hosts)} hosts, {THREADS} threads, timeout {int(timeout)}s")
    with jsonl_path.open("a") as out, log_path.open("a") as err:
        try:
            proc = subprocess.run(
                cmd,
                input="\n".join(hosts) + "\n",
                text=True,
                stdout=out,
                stderr=err,
                timeout=timeout,
            )
            return proc.returncode
        except subprocess.TimeoutExpired:
            log("  iisniper chunk hit the time limit")
            return 124


def git_checkpoint(domain, message):
    if not GIT_PUSH:
        return
    try:
        run(["git", "add", "-A", "state", "runs"])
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


# ---------------------------------------------------------------- per-domain
def scan_domain(domain, progress):
    domain_run = RUNS_DIR / domain
    domain_run.mkdir(parents=True, exist_ok=True)

    if not (domain_run / "subdomains.txt").is_file():
        log(f"  crt.name: resolving {domain}")
        subs = subdomains_for(domain)
        atomic_write(domain_run / "subdomains.txt", "\n".join(subs) + "\n")
        log(f"  crt.name: {len(subs)} unique subdomains")
        git_checkpoint(domain, f"{len(subs)} subdomains")

    subs = read_lines(domain_run / "subdomains.txt")
    hosts = [f"https://{s}" for s in subs]

    scanned = load_scanned_hosts()
    todo = [h for h in hosts if h not in scanned]
    log(f"  hosts: {len(hosts)} total, {len(todo)} not scanned yet")

    jsonl_path = domain_run / "iisniper.jsonl"
    log_path = domain_run / "iisniper.log"
    vuln_path = domain_run / "vulnerable.txt"
    offset = jsonl_path.stat().st_size if jsonl_path.is_file() else 0

    for i in range(0, len(todo), CHUNK_SIZE):
        if time.time() >= DEADLINE - 30:
            log("  budget reached mid-domain")
            return "partial"
        chunk = todo[i:i + CHUNK_SIZE]
        chunk_vuln = domain_run / f"vulnerable.{i // CHUNK_SIZE:04d}.txt"
        rc = iisniper_chunk(chunk, jsonl_path, log_path, chunk_vuln, DEADLINE - time.time())

        rows, offset = parse_jsonl(jsonl_path, offset)
        if not DRY_RUN:
            done = {r.get("url", "").rstrip("/") for r in rows if r.get("url")}
            scanned.update(done)
            save_scanned_hosts(scanned)

        hits = {r.get("url", "").rstrip("/"): r.get("hostname", "") for r in rows if r.get("vulnerable")}
        existing = {}
        for line in read_lines(vuln_path):
            host = line.split("  (")[0].strip()
            existing[host] = line
        for url, hostname in hits.items():
            existing[url] = f"{url}  ({hostname})" if hostname else url
        atomic_write(vuln_path, "\n".join(sorted(existing.values())) + ("\n" if existing else ""))

        progress[domain].update({
            "status": "partial",
            "subdomains": len(subs),
            "scanned": len([h for h in hosts if h in scanned]),
            "findings": len(existing),
            "updated": int(time.time()),
        })
        atomic_write(PROGRESS_FILE, json.dumps(progress, indent=2, sort_keys=True))
        git_checkpoint(domain, f"{len(chunk)} hosts, {len(existing)} hits")

        if rc == 124 and (DEADLINE - time.time()) < 900:
            log("  slow targets and little budget left; stopping here")
            return "partial"

    progress[domain].update({
        "status": "done",
        "subdomains": len(subs),
        "scanned": len(hosts),
        "findings": len(read_lines(vuln_path)),
        "finished": int(time.time()),
        "updated": int(time.time()),
    })
    atomic_write(PROGRESS_FILE, json.dumps(progress, indent=2, sort_keys=True))
    log(f"  done: {progress[domain]['findings']} finding(s)")
    return "done"


# ---------------------------------------------------------------- summary
def write_summary(progress, domains):
    rows = ["# IISniper scan summary", "", f"Updated: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}", ""]
    rows.append("| Domain | Subdomains | Scanned | Findings | Status |")
    rows.append("|---|---|---|---|---|")
    total_hits = 0
    pending = 0
    vuln_lines = []
    for d in domains:
        st = progress.get(d, {})
        total_hits += int(st.get("findings", 0) or 0)
        if st.get("status") != "done":
            pending += 1
        rows.append(
            f"| {d} | {st.get('subdomains', '-')} | {st.get('scanned', 0)} | "
            f"{st.get('findings', 0)} | {st.get('status', 'pending')} |"
        )
        for host in read_lines(RUNS_DIR / d / "vulnerable.txt"):
            vuln_lines.append(f"{host}  [{d}]")
    rows += ["", f"**Total findings:** {total_hits}", f"**Domains pending:** {pending}", ""]
    if vuln_lines:
        rows += ["## Vulnerable hosts", ""] + [f"- {v}" for v in sorted(set(vuln_lines))] + [""]

    atomic_write(SUMMARY_FILE, "\n".join(rows))
    atomic_write(RUNS_DIR / "VULNERABLE.txt", "\n".join(sorted(set(vuln_lines))) + ("\n" if vuln_lines else ""))
    return total_hits, pending


# ---------------------------------------------------------------- main
def main():
    STATE_DIR.mkdir(exist_ok=True)
    RUNS_DIR.mkdir(exist_ok=True)

    if not IISNIPER.is_file():
        log(f"error: {IISNIPER} not found")
        return 1

    forbidden = [a for a in sys.argv[1:] if a in ("--cmd", "--shell")]
    if forbidden:
        log("refusing to run: this automation is detection-only")
        return 2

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
        write_summary({}, [])
        return 0

    log(f"targets: {len(domains)} domain(s), budget {BUDGET_SECONDS}s")

    progress = load_json(PROGRESS_FILE, {})
    for d in domains:
        progress.setdefault(d, {"status": "pending"})

    for d in domains:
        if progress[d].get("status") == "done":
            continue
        if time.time() >= DEADLINE - MIN_DOMAIN_SECONDS:
            log(f"budget exhausted before {d}; leaving it for the next run")
            break

        progress[d]["status"] = "running"
        progress[d]["started"] = int(time.time())
        atomic_write(PROGRESS_FILE, json.dumps(progress, indent=2, sort_keys=True))
        log(f"domain: {d}")

        try:
            status = scan_domain(d, progress)
        except Exception as exc:  # noqa: BLE001
            progress[d].update({"status": "error", "error": f"{type(exc).__name__}: {exc}"})
            atomic_write(PROGRESS_FILE, json.dumps(progress, indent=2, sort_keys=True))
            log(f"  error: {type(exc).__name__}: {exc}")
            status = "error"

        if status != "done":
            break
        time.sleep(2)

    total_hits, pending = write_summary(progress, domains)
    log(f"summary: {total_hits} finding(s), {pending} domain(s) pending")

    unfinished = [d for d in domains if progress.get(d, {}).get("status") != "done"]
    if unfinished:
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
