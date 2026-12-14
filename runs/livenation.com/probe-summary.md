# NemesIIS detection summary

Generated: 2026-12-14T02:20:38.960266+00:00

- Targets: **2**
- Confirmed: **0**
- Suspected wrong vhost / shared front end: **0**
- Blocked/WAF-shaped: **2**
- Unreachable: **0**

| Target | Result | Host | Variant | Build | Status | Notes |
|---|---|---|---|---|---|---|
| https://admin.test08.tour.livenation.com | BLOCKED | admin.test08.tour.livenation.com | - | - | - | 32 blocked-shaped response(s) |
| https://admin.test09.tour.livenation.com | BLOCKED | admin.test09.tour.livenation.com | - | - | - | 32 blocked-shaped response(s) |

## Notes

- A 500 response is not proof of failure: the `Shared Sub New` runs before the pathinfo exception.
- A 404 on every build can mean patched, component absent, or the IP is not the intended vhost.
- `ARRAffinity` + a 404 root usually means Azure/shared front end or wrong Host header.
- Reusing the same URL can hit the compiled-page cache; this script uses a fresh marker per request.
