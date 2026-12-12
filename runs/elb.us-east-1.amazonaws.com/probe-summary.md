# NemesIIS detection summary

Generated: 2026-12-12T14:10:55.389785+00:00

- Targets: **1**
- Confirmed: **0**
- Suspected wrong vhost / shared front end: **0**
- Blocked/WAF-shaped: **0**
- Unreachable: **0**

| Target | Result | Host | Variant | Build | Status | Notes |
|---|---|---|---|---|---|---|
| http://mexzapataelb-e8c6a56362816cf1.elb.us-east-1.amazonaws.com | no hit | mexzapataelb-e8c6a56362816cf1.elb.us-east-1.amazonaws.com | - | - | 200 | root=703B |

## Notes

- A 500 response is not proof of failure: the `Shared Sub New` runs before the pathinfo exception.
- A 404 on every build can mean patched, component absent, or the IP is not the intended vhost.
- `ARRAffinity` + a 404 root usually means Azure/shared front end or wrong Host header.
- Reusing the same URL can hit the compiled-page cache; this script uses a fresh marker per request.
