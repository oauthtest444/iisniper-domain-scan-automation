# NemesIIS detection summary

Generated: 2026-12-11T11:58:17.498075+00:00

- Targets: **1**
- Confirmed: **1**
- Suspected wrong vhost / shared front end: **0**
- Blocked/WAF-shaped: **0**
- Unreachable: **0**

| Target | Result | Host | Variant | Build | Status | Notes |
|---|---|---|---|---|---|---|
| https://tp.toyotaphithan.com | CONFIRMED | tp.toyotaphithan.com | doc_header | /Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_fcbb17e70d035e22/default.aspx | 200 | header:X-Marker |

## Confirmed

- `https://tp.toyotaphithan.com` — `header:X-Marker` via `doc_header` on `/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_fcbb17e70d035e22/default.aspx` (HTTP 200)

## Notes

- A 500 response is not proof of failure: the `Shared Sub New` runs before the pathinfo exception.
- A 404 on every build can mean patched, component absent, or the IP is not the intended vhost.
- `ARRAffinity` + a 404 root usually means Azure/shared front end or wrong Host header.
- Reusing the same URL can hit the compiled-page cache; this script uses a fresh marker per request.
