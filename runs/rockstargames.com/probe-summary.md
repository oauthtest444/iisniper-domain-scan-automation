# NemesIIS detection summary

Generated: 2026-12-18T01:36:32.872232+00:00

- Targets: **6**
- Confirmed: **0**
- Suspected wrong vhost / shared front end: **0**
- Blocked/WAF-shaped: **0**
- Unreachable: **0**

| Target | Result | Host | Variant | Build | Status | Notes |
|---|---|---|---|---|---|---|
| https://prod.p01ams.pod.rockstargames.com | no hit | prod.p01ams.pod.rockstargames.com | - | - | 403 | root=1233B |
| https://prod.p01ewr.pod.rockstargames.com | no hit | prod.p01ewr.pod.rockstargames.com | - | - | 403 | root=1233B |
| https://prod.p01sjc.pod.rockstargames.com | no hit | prod.p01sjc.pod.rockstargames.com | - | - | 403 | root=1233B |
| https://prod.p02ams.pod.rockstargames.com | no hit | prod.p02ams.pod.rockstargames.com | - | - | 403 | root=1233B |
| https://prod.p02ewr.pod.rockstargames.com | no hit | prod.p02ewr.pod.rockstargames.com | - | - | 403 | root=1233B |
| https://prod.p02sjc.pod.rockstargames.com | no hit | prod.p02sjc.pod.rockstargames.com | - | - | 403 | root=1233B |

## Notes

- A 500 response is not proof of failure: the `Shared Sub New` runs before the pathinfo exception.
- A 404 on every build can mean patched, component absent, or the IP is not the intended vhost.
- `ARRAffinity` + a 404 root usually means Azure/shared front end or wrong Host header.
- Reusing the same URL can hit the compiled-page cache; this script uses a fresh marker per request.
