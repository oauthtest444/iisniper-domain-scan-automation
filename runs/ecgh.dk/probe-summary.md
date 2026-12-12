# NemesIIS detection summary

Generated: 2026-12-12T14:02:28.059366+00:00

- Targets: **5**
- Confirmed: **0**
- Suspected wrong vhost / shared front end: **0**
- Blocked/WAF-shaped: **5**
- Unreachable: **0**

| Target | Result | Host | Variant | Build | Status | Notes |
|---|---|---|---|---|---|---|
| https://carvaluation.ecgh.dk | BLOCKED | carvaluation.ecgh.dk | - | - | - | 32 blocked-shaped response(s) |
| https://criteofeed.ecgh.dk | BLOCKED | criteofeed.ecgh.dk | - | - | - | 32 blocked-shaped response(s) |
| https://features.ecgh.dk | BLOCKED | features.ecgh.dk | - | - | - | 32 blocked-shaped response(s) |
| https://listingreply.ecgh.dk | BLOCKED | listingreply.ecgh.dk | - | - | - | 32 blocked-shaped response(s) |
| https://userlookupservice.ecgh.dk | BLOCKED | userlookupservice.ecgh.dk | - | - | - | 32 blocked-shaped response(s) |

## Notes

- A 500 response is not proof of failure: the `Shared Sub New` runs before the pathinfo exception.
- A 404 on every build can mean patched, component absent, or the IP is not the intended vhost.
- `ARRAffinity` + a 404 root usually means Azure/shared front end or wrong Host header.
- Reusing the same URL can hit the compiled-page cache; this script uses a fresh marker per request.
