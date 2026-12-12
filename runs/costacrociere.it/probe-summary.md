# NemesIIS detection summary

Generated: 2026-12-12T07:14:34.687226+00:00

- Targets: **1**
- Confirmed: **1**
- Suspected wrong vhost / shared front end: **0**
- Blocked/WAF-shaped: **0**
- Unreachable: **0**

| Target | Result | Host | Variant | Build | Status | Notes |
|---|---|---|---|---|---|---|
| http://www.partievincidubai.costacrociere.it | CONFIRMED | www.partievincidubai.costacrociere.it | doc_body | /Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_ef68d661186ea5c4/default.aspx | 400 | body |

## Confirmed

- `http://www.partievincidubai.costacrociere.it` — `body` via `doc_body` on `/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_ef68d661186ea5c4/default.aspx` (HTTP 400)

## Notes

- A 500 response is not proof of failure: the `Shared Sub New` runs before the pathinfo exception.
- A 404 on every build can mean patched, component absent, or the IP is not the intended vhost.
- `ARRAffinity` + a 404 root usually means Azure/shared front end or wrong Host header.
- Reusing the same URL can hit the compiled-page cache; this script uses a fresh marker per request.
