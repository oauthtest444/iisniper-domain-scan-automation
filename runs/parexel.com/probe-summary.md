# NemesIIS detection summary

Generated: 2026-12-14T09:48:26.484723+00:00

- Targets: **5**
- Confirmed: **0**
- Suspected wrong vhost / shared front end: **0**
- Blocked/WAF-shaped: **5**
- Unreachable: **0**

| Target | Result | Host | Variant | Build | Status | Notes |
|---|---|---|---|---|---|---|
| https://dr.logistics.parexel.com | BLOCKED | dr.logistics.parexel.com | - | - | - | 32 blocked-shaped response(s) |
| https://earlyphase.clientportal.parexel.com | BLOCKED | earlyphase.clientportal.parexel.com | - | - | - | 32 blocked-shaped response(s) |
| https://prd.logistics.parexel.com | BLOCKED | prd.logistics.parexel.com | - | - | - | 32 blocked-shaped response(s) |
| https://scp.clientportal.parexel.com | BLOCKED | scp.clientportal.parexel.com | - | - | - | 32 blocked-shaped response(s) |
| https://uat.logistics.parexel.com | BLOCKED | uat.logistics.parexel.com | - | - | - | 32 blocked-shaped response(s) |

## Notes

- A 500 response is not proof of failure: the `Shared Sub New` runs before the pathinfo exception.
- A 404 on every build can mean patched, component absent, or the IP is not the intended vhost.
- `ARRAffinity` + a 404 root usually means Azure/shared front end or wrong Host header.
- Reusing the same URL can hit the compiled-page cache; this script uses a fresh marker per request.
