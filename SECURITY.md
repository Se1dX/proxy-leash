# Security Policy

## Defense-in-Depth Architecture

Proxy Leash enforces zero-leak routing across three independent layers:

1. **Kernel / OS Firewall Layer (Fail-Closed):**
   - **Linux:** Dedicated `PROXY_LEASH_OUT` chain in `iptables` and `ip6tables` bound to group `proxyonly`, explicitly rejecting local DNS resolvers (`lo` UDP/TCP 53, 5353, 5355) and all non-loopback packets.
   - **Windows:** Windows Filtering Platform (`netsh advfirewall`) outbound `block` rules for every `*.exe` inside target application trees blocking all non-loopback IPv4 (`1.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255`) and external IPv6 (`2000::/3,fc00::/7,fe80::/10,ff00::/8`).
2. **Application-Layer Leak Hardening:**
   - Chromium/Electron `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost"` blocks OS DNS Client (`Dnscache` / `systemd-resolved`) resolution leaks.
   - `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` prevents WebRTC UDP leaks.
   - Corporate `NO_PROXY` overrides are replaced with `127.0.0.1,localhost,::1`.
3. **24/7 Watchdog & Anti-Bypass:**
   - 250ms proxy liveness monitoring + periodic cascade Geo-IP checks (`1.1.1.1/cdn-cgi/trace`, `cloudflare.com/cdn-cgi/trace`, `api.country.is`).
   - Unauthorized direct launches missing `--proxy-server=` are terminated immediately (`block` default).

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories rather than opening a public issue. Include reproduction steps, OS version, and relevant diagnostic output from `proxy-leash --status`.
