# OnlyHTTPSConverter

Android app for checking whether supplied HTTP proxy endpoints also expose a real HTTPS proxy service.

## First-stage scope

- Bulk input as `IP:PORT`, one endpoint per line.
- Optional username/password for HTTP Basic proxy authentication.
- Optional SNI candidate hostnames, one per line.
- Tests TLS handshakes and then sends an HTTP `CONNECT example.com:443` request inside TLS.
- Reports only endpoints that return HTTP 200 to the CONNECT request.
- Tries the supplied port plus a small list of common alternate ports.

## Important limitations

This app does **not** turn a plain HTTP-only proxy into HTTPS. It has no bridge, VPS, Cloudflare dependency, or remote relay. It only detects an HTTPS proxy service that already exists on the supplied IP (possibly on a common alternate port).

SNI cannot reliably be guessed from an IP address alone. Supply candidate hostnames when the proxy requires SNI. When no SNI is supplied, the app tests TLS without SNI and relies on the Android system trust store for certificate-chain validation.

The app performs active network probes. Only test proxy servers you own or are authorized to use. Results can be affected by rate limits, firewalls, authentication schemes other than Basic, and provider-specific behavior.

## Build

GitHub Actions builds a debug APK on every push to `main`. Download it from the workflow run's Artifacts section.
