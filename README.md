# OnlyHTTPSConverter

Android app for checking whether supplied HTTP proxy endpoints also expose a real HTTPS proxy service.

## Current implementation

- Bulk input as `IP:PORT`, one endpoint per line.
- Optional username/password for HTTP Basic proxy authentication.
- Optional SNI candidate hostnames, one per line.
- Attempts automatic SNI discovery from reverse DNS (PTR) and DNS names in the trusted certificate presented without SNI.
- Validates candidate SNI names with TLS certificate hostname verification.
- Sends an HTTP `CONNECT example.com:443` request inside the verified TLS connection.
- Reports only endpoints that return HTTP 200 to the CONNECT request.
- Tries the supplied port plus a small list of common alternate ports.
- Does not show failed endpoints as confirmed results.

## Important limitations

This app does **not** turn a plain HTTP-only proxy into HTTPS. It has no bridge, VPS, Cloudflare dependency, or remote relay. It only detects an HTTPS proxy service that already exists on the supplied IP (possibly on a common alternate port).

SNI cannot reliably be derived from an IP address alone. PTR records and certificate SANs provide candidate names, not proof by themselves. A candidate is reported only after TLS certificate hostname verification and a successful HTTPS CONNECT response. If neither source yields the correct name, manual SNI input may still be needed.

The current implementation supports IPv4 input and HTTP Basic proxy authentication. It does not claim support for other authentication schemes. A negative result is not proof that the server cannot provide HTTPS proxy service; the service may use another port, SNI name, or authentication method.

The app performs active network probes. Only test proxy servers you own or are authorized to use.

## Build validation

GitHub Actions compiles the app to check for build errors. APK artifact publishing is disabled until the requested functionality is complete and verified.
