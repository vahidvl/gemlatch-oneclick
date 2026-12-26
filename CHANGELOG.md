# Changelog

## v0.2.1 — 2026-12-26

- **Doctor:** "Check connection" runs five plain-language checks (gateway downloaded/running, Tailscale connected, private link online, link ready) — never shows your key.
- **New private link:** rotate your key in one click; the old link stops working instantly.
- **Recent folders:** your last folders appear as chips on the start screen; one click switches.
- **Read-only mode:** Gemini can look, never change files.
- **Update notice:** the app tells you when a newer release is out.
- Taller window (520×920) so nothing is clipped; redesigned setup screen; premium 3D success check; aligned buttons; folder field shows the end of long paths; folder icon no longer overlaps the path.
- Tailscale console window is gone and its window closes itself after sign-in.
- Hardening: stale-gateway cleanup kills only the process listening on port 3006; a failed gateway-binary replace now errors loudly; archive extraction capped at 500 MB; `secret.key` restricted to your user account.

## v0.2.0 — 2026-12-24

- Chrome profile picker: profiles are preloaded at startup and listed in-app with thumbnail and account email; the chosen profile opens exactly, never the last-used one.
- Tailscale runs fully in the background for returning users — no window on your monitor. First-time users are taken straight to the sign-up page.
- Faster Connect: the verified GemLatch download is cached for 6 hours instead of re-downloading every time.
- A stale gateway holding port 3006 is cleared automatically.
- Security hardening: the private key is redacted from every log line, downloads are restricted to official GemLatch release URLs with a size cap, and a gateway that dies immediately no longer reports "connected".
- Added BUILD.md and build.ps1 for building from source on Windows.
- Docs: user guide and architecture overview.

## v0.1.0 — 2026-12-23
- First public release (Windows x64).
- Three-click setup: folder picker, verified GemLatch download, Tailscale
  sign-in/Funnel, stable private link copied to clipboard.
- Browser & profile picker opening Gemini Developer Mode.
- Premium three-screen UI, tray app, run-at-startup, subtle sounds.
- Security hardening: key redaction in logs, official-download allowlist,
  gateway liveness check.
