# IISniper Domain Scan Automation

Automated, resumable domain -> subdomain -> IIS/ASP.NET header filter -> marker
probe pipeline on GitHub Actions.

**Detection only.** The probe writes a marker (`X-Marker` header or
`NEMESIIS:<marker>` body) and never starts a process. `--cmd` / `--shell` style
execution is not part of this repository.

```
targets.txt (domains)
      |
      v
first unfinished domain  e.g. abc.com
      |
      v
GET https://crt.name/v1/search?apex=abc.com
      |
      v
subdomains -> https://<sub>/testttt/testtttt.js   (fallback: /)
      |
      v
keep only responses with BOTH:
  Server: Microsoft-IIS...        (prefix match)
  X-Powered-By: ASP.NET           (substring match)
      |
      v
iis-target.txt + runs/<domain>/iis-target.txt
      |
      v
python3 tools/nemesiis_probe.py -l <hosts> --turbo --threads 12 \
  --jsonl runs/<domain>/probe.jsonl --summary runs/<domain>/probe-summary.md
      |
      v
runs/<domain>/vulnerable.txt
runs/VULNERABLE.txt, runs/summary.md
state/progress.json, state/header-checked.txt  (committed back)
```

## Triggers

- **Manual:** Actions -> **IISniper Domain Scan** -> Run workflow.
- **Schedule:** hourly wake-up at `:55` (`cron: "55 * * * *"`).

Editing `targets.txt` does **not** start a scan. There is no `push` trigger.

### 6 h 55 m auto-run gate

The schedule fires every hour, but the job only proceeds when at least
**24,780 s (6 h 55 m)** have passed since the last automatic start. The
timestamp is stored in `state/last-auto-run`; skipped wake-ups exit before
doing any work.

### Pruning before auto-start

Only scheduled runs and internal continuation runs (`auto=true`) prune
`targets.txt`. Domains whose `state/progress.json` status is `done` are moved
to `state/completed-domains.txt` and removed from `targets.txt`. Manual runs
never prune.

## Run time and auto-restart

- Scan budget **5 h 50 m** (`RUN_BUDGET_SECONDS=21000`) inside a 350-minute step
  and a 6-hour job limit.
- At the budget, progress is committed and `state/.restart` asks for a
  continuation run.
- The next run skips completed domains (`state/progress.json`) and
  already-checked hosts (`state/header-checked.txt`), and does not re-probe
  hosts already present in `probe.jsonl`.
- `concurrency` prevents overlapping runs.

### Dispatch 502 handling

`gh workflow run` is retried 5 times with backoff. If GitHub keeps returning
HTTP 502/5xx, the job emits a warning instead of failing; the hourly schedule
picks the work up again.

## Usage

1. Edit `targets.txt`:
   ```
   abc.com
   xyz.com
   ```
2. Commit and push (this alone does nothing).
3. Actions -> **IISniper Domain Scan** -> Run workflow.
4. Results: `iis-target.txt`, `runs/summary.md`, `runs/VULNERABLE.txt`,
   `runs/<domain>/probe.jsonl`.

Dispatch inputs:

| Input | Meaning |
|---|---|
| `target` | one-off domain for this run only; committed `targets.txt` untouched |
| `dry_run` | enumerate + header filter only, skip the probe |
| `reset` | wipe `state/` and `runs/` |
| `budget_seconds` | budget override (`0` = default 21000) |
| `auto` | internal continuation flag; do not set manually |

## Header filter

- Paths tried per host: `/testttt/testtttt.js` first, then `/`.
- Schemes: `https`, then `http`.
- Match requires `Server` to start with `microsoft-iis` **and**
  `X-Powered-By` to contain `asp.net`.
- `iis-target.txt` holds `scheme://host` URLs that passed; the probe is run on
  that list.

## Local run

```bash
RUN_BUDGET_SECONDS=3600 GIT_PUSH=0 python3 tools/scan.py
# enumerate + header filter only:
DRY_RUN=1 RUN_BUDGET_SECONDS=300 GIT_PUSH=0 python3 tools/scan.py
# prune completed domains (same as scheduled runs):
python3 tools/scan.py --prune-targets
```

## Layout

```
targets.txt                        active domain list
iis-target.txt                     hosts that passed the header filter
tools/scan.py                      crt.name -> header filter -> probe driver
tools/nemesiis_probe.py            marker-only probe
state/progress.json                per-domain status
state/header-checked.txt           hosts already header-checked
state/completed-domains.txt        domains removed by prune
state/last-auto-run                last scheduled start (epoch)
state/crt/<domain>.json            cached crt.name results
state/.restart                     unfinished domains for the next run
runs/<domain>/subdomains.txt       enumerated subdomains
runs/<domain>/iis-target.txt       per-domain header matches
runs/<domain>/probe.jsonl          raw probe results
runs/<domain>/probe.log            probe stderr
runs/<domain>/vulnerable.txt       confirmed hosts
runs/summary.md                    table of all domains
runs/VULNERABLE.txt                global hit list
.github/workflows/scan.yml         automation
```

## Configuration

| Env / secret | Default | Meaning |
|---|---|---|
| `RUN_BUDGET_SECONDS` | `21000` | scan wall-clock budget |
| `DOMAIN_SLICE` | `500` | hosts header-checked per domain per pass |
| `HEADER_THREADS` | `50` | concurrent header checks |
| `HEADER_TIMEOUT` | `8` | header request timeout (s) |
| `PROBE_THREADS` | `12` | `--threads` for the probe |
| `IIS_PROBE_PATHS` | `/testttt/testtttt.js,/` | header-filter paths |
| `TARGETS_FILE` | `targets.txt` | domain list override |
| `CRT_API` | `https://crt.name/v1/search` | subdomain source |
| `GIT_PUSH` | `0` local, `1` CI | commit checkpoints during a run |
| `DRY_RUN` | `0` | skip probe requests |
| `DISCORD_WEBHOOK_URL` | unset | optional hit notification |

Only add domains you are authorized to test. The marker payload compiles VB.NET
on the target, so it is not a passive check.
