# NemesIIS detection summary

Generated: 2026-12-12T14:18:53.968787+00:00

- Targets: **9**
- Confirmed: **0**
- Suspected wrong vhost / shared front end: **0**
- Blocked/WAF-shaped: **9**
- Unreachable: **0**

| Target | Result | Host | Variant | Build | Status | Notes |
|---|---|---|---|---|---|---|
| https://abm.emaplan.com | BLOCKED | abm.emaplan.com | - | - | - | 32 blocked-shaped response(s) |
| https://abmuat.emaplan.com | BLOCKED | abmuat.emaplan.com | - | - | - | 32 blocked-shaped response(s) |
| https://content.emaplan.com | BLOCKED | content.emaplan.com | - | - | - | 32 blocked-shaped response(s) |
| https://externalbeta2.emaplan.com | BLOCKED | externalbeta2.emaplan.com | - | - | - | 32 blocked-shaped response(s) |
| https://lbsbeta.emaplan.com | BLOCKED | lbsbeta.emaplan.com | - | - | - | 32 blocked-shaped response(s) |
| https://lbsdemo.emaplan.com | BLOCKED | lbsdemo.emaplan.com | - | - | - | 32 blocked-shaped response(s) |
| https://mta.emaplan.com | BLOCKED | mta.emaplan.com | - | - | - | 32 blocked-shaped response(s) |
| https://nfu-qa.emaplan.com | BLOCKED | nfu-qa.emaplan.com | - | - | - | 32 blocked-shaped response(s) |
| https://nonprodmta.emaplan.com | BLOCKED | nonprodmta.emaplan.com | - | - | - | 32 blocked-shaped response(s) |

## Notes

- A 500 response is not proof of failure: the `Shared Sub New` runs before the pathinfo exception.
- A 404 on every build can mean patched, component absent, or the IP is not the intended vhost.
- `ARRAffinity` + a 404 root usually means Azure/shared front end or wrong Host header.
- Reusing the same URL can hit the compiled-page cache; this script uses a fresh marker per request.
