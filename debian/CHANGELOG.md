# Changelog

## 0.1.0 — Unreleased Debian hardening

- Package the existing Debian VPN Manager and current runtime fix.
- Separate service, protocol, transport, and host diagnostics, validating
  provider payloads and distinguishing anonymous authentication from failure.
- Add egress-only failover with configurable scoring, confirmations,
  cooldown, and a recoverable proxy transaction.
- Detect the OpenCode background service's current loopback endpoint using
  native registration and its API. Monitor existing tailnet and host services.
- Add JSON CLI output, rolling availability metrics, Debian installer,
  systemd units, and a Debian 12/13 test workflow.
