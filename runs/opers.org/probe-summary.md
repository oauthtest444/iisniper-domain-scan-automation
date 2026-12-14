# NemesIIS detection summary

Generated: 2026-12-14T04:01:12.185797+00:00

- Targets: **4**
- Confirmed: **0**
- Suspected wrong vhost / shared front end: **0**
- Blocked/WAF-shaped: **4**
- Unreachable: **0**

| Target | Result | Host | Variant | Build | Status | Notes |
|---|---|---|---|---|---|---|
| https://content-test.opers.org | BLOCKED | content-test.opers.org | - | - | - | 32 blocked-shaped response(s) |
| https://content.opers.org | BLOCKED | content.opers.org | - | - | - | 32 blocked-shaped response(s) |
| https://student-exemption-env3.opers.org | BLOCKED | student-exemption-env3.opers.org | - | - | - | 32 blocked-shaped response(s) |
| https://student-exemption.opers.org | BLOCKED | student-exemption.opers.org | - | - | - | 32 blocked-shaped response(s) |

## Notes

- A 500 response is not proof of failure: the `Shared Sub New` runs before the pathinfo exception.
- A 404 on every build can mean patched, component absent, or the IP is not the intended vhost.
- `ARRAffinity` + a 404 root usually means Azure/shared front end or wrong Host header.
- Reusing the same URL can hit the compiled-page cache; this script uses a fresh marker per request.
