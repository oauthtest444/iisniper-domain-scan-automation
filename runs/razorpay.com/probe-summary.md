# NemesIIS detection summary

Generated: 2026-12-16T14:18:33.510910+00:00

- Targets: **3**
- Confirmed: **0**
- Suspected wrong vhost / shared front end: **0**
- Blocked/WAF-shaped: **3**
- Unreachable: **0**

| Target | Result | Host | Variant | Build | Status | Notes |
|---|---|---|---|---|---|---|
| https://click.marketing.razorpay.com | BLOCKED | click.marketing.razorpay.com | - | - | - | 32 blocked-shaped response(s) |
| https://posrevenue.razorpay.com | BLOCKED | posrevenue.razorpay.com | - | - | - | 32 blocked-shaped response(s) |
| https://view.marketing.razorpay.com | BLOCKED | view.marketing.razorpay.com | - | - | - | 32 blocked-shaped response(s) |

## Notes

- A 500 response is not proof of failure: the `Shared Sub New` runs before the pathinfo exception.
- A 404 on every build can mean patched, component absent, or the IP is not the intended vhost.
- `ARRAffinity` + a 404 root usually means Azure/shared front end or wrong Host header.
- Reusing the same URL can hit the compiled-page cache; this script uses a fresh marker per request.
