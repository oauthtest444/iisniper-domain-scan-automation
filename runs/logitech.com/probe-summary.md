# NemesIIS detection summary

Generated: 2026-12-13T14:56:56.777174+00:00

- Targets: **2**
- Confirmed: **1**
- Suspected wrong vhost / shared front end: **1**
- Blocked/WAF-shaped: **1**
- Unreachable: **0**

| Target | Result | Host | Variant | Build | Status | Notes |
|---|---|---|---|---|---|---|
| https://alert.logitech.com | CONFIRMED | alert.logitech.com | doc_body | /Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3/default.aspx | 404 | body |
| https://office.logitech.com | VHOST? | office.logitech.com | - | - | 404 | root=18B arrafinity=False default_iis=False |

## Confirmed

- `https://alert.logitech.com` — `body` via `doc_body` on `/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3/default.aspx` (HTTP 404)

## Notes

- A 500 response is not proof of failure: the `Shared Sub New` runs before the pathinfo exception.
- A 404 on every build can mean patched, component absent, or the IP is not the intended vhost.
- `ARRAffinity` + a 404 root usually means Azure/shared front end or wrong Host header.
- Reusing the same URL can hit the compiled-page cache; this script uses a fresh marker per request.
