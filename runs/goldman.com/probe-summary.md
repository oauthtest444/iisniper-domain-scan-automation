# NemesIIS detection summary

Generated: 2026-12-12T21:06:45.646210+00:00

- Targets: **4**
- Confirmed: **0**
- Suspected wrong vhost / shared front end: **0**
- Blocked/WAF-shaped: **4**
- Unreachable: **0**

| Target | Result | Host | Variant | Build | Status | Notes |
|---|---|---|---|---|---|---|
| https://gsg-uk.goldman.com | BLOCKED | gsg-uk.goldman.com | - | - | - | 32 blocked-shaped response(s) |
| https://gsg.goldman.com | BLOCKED | gsg.goldman.com | - | - | - | 32 blocked-shaped response(s) |
| https://gspf.goldman.com | BLOCKED | gspf.goldman.com | - | - | - | 32 blocked-shaped response(s) |
| https://www.gsg-uk.goldman.com | BLOCKED | www.gsg-uk.goldman.com | - | - | - | 32 blocked-shaped response(s) |

## Notes

- A 500 response is not proof of failure: the `Shared Sub New` runs before the pathinfo exception.
- A 404 on every build can mean patched, component absent, or the IP is not the intended vhost.
- `ARRAffinity` + a 404 root usually means Azure/shared front end or wrong Host header.
- Reusing the same URL can hit the compiled-page cache; this script uses a fresh marker per request.
