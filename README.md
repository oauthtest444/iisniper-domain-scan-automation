# IISniper Domain Scan Automation

Automated, resumable domain -> subdomain -> IISniper scanning on GitHub Actions.

**Detection only.** The workflow always runs IISniper with `--body --raw --json`
(marker check). `--cmd` and `--shell` are never used, and `tools/scan.py` refuses
to run if they ever appear in the command.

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
https://a.abc.com, https://b.abc.com, ...
      |
      v
iisniper.py --pipeline --body --raw --json --iis-only -o vulnerable.txt
      |
      v
runs/<domain>/iisniper.jsonl + vulnerable.txt
state/progress.json  (committed back)
```

## Run time and auto-restart

- GitHub caps a job at 6 hours, so the scan budget is **5 h 50 m** (`RUN_BUDGET_SECONDS=21000`) inside a 6 h job / 355 min step.
- At the budget, progress is committed and `state/.restart` triggers `gh workflow run` for the next run.
- Next run skips completed domains (`state/progress.json`) and already-scanned hosts (`state/scanned-hosts.txt`).
- Cron every 6 h is a safety net; `concurrency` blocks overlap.

## Usage

1. Edit `targets.txt`:
   ```
   abc.com
   xyz.com
   ```
2. Commit -> auto-run (`targets.txt` push trigger), or Actions -> **IISniper Domain Scan** -> Run workflow.
3. Results: `runs/summary.md`, `runs/VULNERABLE.txt`, per-domain folders.

Manual dispatch inputs: `target` (one-off domain), `dry_run` (enumerate only),
`reset` (wipe state).

Only add domains you are authorized to test. The detection payload compiles
VB.NET on the target, so it is not a passive check.

## Local run

```bash
git clone https://github.com/ynsmroztas/IISniper.git vendor/IISniper
RUN_BUDGET_SECONDS=3600 GIT_PUSH=0 python3 tools/scan.py
# enumerate only, no exploit requests:
DRY_RUN=1 RUN_BUDGET_SECONDS=300 GIT_PUSH=0 python3 tools/scan.py
```

## Layout

```
targets.txt                        domain list (edited by you)
tools/scan.py                      crt.name + IISniper driver
state/progress.json                per-domain status
state/scanned-hosts.txt            global host dedupe
state/crt/<domain>.json            cached crt.name results
runs/<domain>/subdomains.txt       enumerated subdomains
runs/<domain>/iisniper.jsonl       raw IISniper JSON results
runs/<domain>/iisniper.log         IISniper stderr
runs/<domain>/vulnerable.txt       matched hosts (+ hostname)
runs/summary.md                    table of all domains
runs/VULNERABLE.txt                global hit list
.github/workflows/scan.yml         automation
vendor/IISniper/                   cloned at runtime, pinned to 4174ed2
```

## Configuration

| Env / secret | Default | Meaning |
|---|---|---|
| `RUN_BUDGET_SECONDS` | `21000` | scan wall-clock budget |
| `IISNIPER_CHUNK` | `60` | hosts per pipeline invocation |
| `IISNIPER_THREADS` | `30` | `--threads` |
| `IISNIPER_TIMEOUT` | `10` | per-request `--timeout` |
| `IISNIPER_IIS_ONLY` | `1` | skip non-IIS hosts |
| `CRT_API` | `https://crt.name/v1/search` | subdomain source |
| `DISCORD_WEBHOOK_URL` | unset | optional hit notification |

## Manual one-liner

```bash
cat hosts.txt | python3 vendor/IISniper/iisniper.py --pipeline --body --raw --threads 10 --iis-only -o vulnerable.txt
```

`hosts.txt` = `https://`-prefixed subdomains from
`https://crt.name/v1/search?apex=<domain>`.
