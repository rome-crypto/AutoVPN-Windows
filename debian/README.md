# AutoVPN Manager for Debian

AutoVPN manages the existing per-user sing-box HTTP/SOCKS5 proxy. Bootstrap
defaults to `127.0.0.1:10809` with a private Xray backend on
`127.0.0.1:10810`; upgrades read listener ports from the active config.
Native VLESS profiles go through sing-box; XHTTP and other Xray profiles use
the loopback backend. There is
no system-wide default route, TUN device, firewall reload, or direct bypass
when the VPN is down. The phone/Tailscale exit node remains a separate
system-level routing path and continues to use its existing split rules.

## Install on Debian 12 or 13

1. As an administrator, install `python3`, `curl`, `ca-certificates`,
   `systemd` and `util-linux` with APT. Use an ordinary user for the steps
   below. Work from a logged-in session with a running `systemctl --user`.
2. Install a supported [sing-box release](https://github.com/SagerNet/sing-box/releases)
   (1.12 or newer) as `/usr/local/bin/sing-box` or `/usr/bin/sing-box`.
   Obtain an [Xray-core release](https://github.com/XTLS/Xray-core/releases)
   with XHTTP support for your architecture and extract the `xray` executable
   to a private path. Verify the release checksums before installing either
   binary. The workflow records a tested version of each core.
3. From this directory, install the files:

   ```sh
   sh install.sh --xray /absolute/path/to/verified/xray
   systemctl --user daemon-reload
   ```

4. Edit `~/.config/vpn-manager/subscriptions.json` locally. It is a JSON array
   of private HTTPS subscription URLs (initially `[]`). The manager accepts
   VLESS subscription lists in plain text and base64. Keep the file at `0600`.
   Bootstrap the first usable pair and enable its startup:

   ```sh
   ~/.local/bin/vpnctl refresh
   systemctl --user enable vpn-xray.service sing-box.service
   systemctl --user enable --now vpn-manager.timer
   ~/.local/bin/vpnctl doctor
   ```

   `refresh` starts a verified candidate if there was no active config. If
   it fails, check the subscription and `vpnctl logs` after the timer is
   running. A different sing-box configuration in the same path is left
   alone; use an account dedicated to AutoVPN if you already use that path
   for a custom TUN setup. For an unattended server boot, an administrator
   may enable linger for this user with `loginctl enable-linger USER`.

The installer is safe to rerun: it skips matching files, keeps subscriptions
and runtime state, and keeps existing systemd units unless explicitly given
`--replace-units`. It creates a private archive at
`~/.local/state/vpn-manager/backups/` before replacing existing files. It
does not enable, reload or restart units.

### Upgrade an existing installation

Stop only the manager timer and wait for any active `vpn-manager.service`
tick to finish before upgrading. Keep the listener cores running. Run
`vpnctl doctor` before and after the upgrade, and check that your SSH and
tailnet sessions still work. Keep local or out-of-band access during a
production migration. Start the user timer again after you are ready.

If you must undo a file upgrade, stop the timer, wait for the manager to
finish, and restore the necessary files from the installer's private tar
archive into your home directory (list it with `tar -tf` first). Run
`systemctl --user daemon-reload`. If you restored core configs, verify them
and use `vpnctl restart` to load them. This is separate from `vpnctl rollback`,
which switches the current VPN profile back to the previous pair.

### Uninstall

Back up the private manager directory and active sing-box configuration.
From local or out-of-band access, disable and stop only the **user**
`vpn-manager.timer`, then wait for the manager to exit. If this account can
lose its AutoVPN proxy, disable and stop its user `sing-box.service` and
`vpn-xray.service`. Remove only the launcher and manager-owned files and
units from this installer, restore any pre-existing units from the backup,
then run `systemctl --user daemon-reload`. Keep subscriptions, core configs,
and backups outside Git. System services and routing are separately managed.

## CLI

| Command | Behavior |
| --- | --- |
| `vpnctl status` | Cached health, selected profile, and subscription status. |
| `vpnctl doctor` | Live HTTP and SOCKS5 checks, core configs, permissions, and systemd status. Optional host components are reported separately. |
| `vpnctl test` | Live health plus isolated probes of cached candidates. No server switch or state write. |
| `vpnctl servers` | Cached candidates ranked by access, latency, and stability. |
| `vpnctl refresh` | Fetch subscriptions, retain last usable caches, and start an initial pair if needed. |
| `vpnctl restart` | Preflight and restart the current per-user proxy pair. |
| `vpnctl rollback` | Preflight and restore the previous pair. A successful rollback saves the pair it replaces. |
| `vpnctl logs` | Redacted manager events from the user journal. |
| `vpnctl services` | Inspect OpenCode, Tailscale Serve, Relay, Homelab, and local host services. |
| `vpnctl metrics` | Rolling per-service availability, sample count, and mean latency. |
| `vpnctl version` | Installed manager version. |
| `vpnctl proxy opencode` | Run OpenCode with the local HTTP proxy only for that process and its children. |
| `vpnctl exit status` | Inspect the existing Tailscale, phone exit, and nftables service state. |
| `vpnctl exit on\|off\|restart` | Explicitly call the existing `/run/phone-control.sock` helper. `restart` applies to the phone proxy, not the Tailscale daemon. |
| `vpnctl exit routes FILE` | Submit a private routes JSON file to the existing phone controller for validation and application with its own rollback. |

Use `vpnctl doctor --json`, `vpnctl services --json` or `vpnctl metrics --json`
for a JSON object. CLI exit codes are `0` for success, `1` for incomplete
required checks or failed operation, `2` for invalid syntax, and `75` if
another operation holds the manager lock. Optional checks may report
`UNKNOWN` without failing `doctor`.

The exit commands require the pre-existing phone controller and its socket
permissions. The installer does not install a Tailscale exit node, change
Tailscale preferences, or load nftables rules. The controller checks that the
existing phone capture policy is intact before applying changes. A regular
user may lack permission to list nftables; in that case `status` still
reports the nftables and phone-policy units. Changes to the phone exit can
affect its clients; keep an independent path to the host before operating it.

OpenCode diagnostics resolve the current local registration, then validate
`/api/info` using the native CLI. They verify the advertised loopback
listener and compare the process proxy environment to the actual VPN port.
The manager does not create Serve routes, expose OpenCode publicly,
re-pair clients, or alter authorization. Reporting an advertised HTTPS
endpoint does not prove that a paired iPhone can connect.

If a change is needed for an OpenCode user service, use `systemctl --user edit opencode`
and set `HTTP_PROXY`/`HTTPS_PROXY` (upper and lower case) to
the active loopback URL from `vpnctl doctor --json` in its `[Service]` environment. Do this only for the
OpenCode service, not in `/etc/environment`. Preserve the existing
`NO_PROXY`/`no_proxy` list and include required LAN, Docker and tailnet hosts
by their exact names or IP addresses; support for CIDR in `NO_PROXY` varies
by client. The CLI launcher keeps an existing bypass list and adds loopback,
`.local` and `.ts.net`.

## Health and failover

Independent HTTPS probes cover OpenAI API, ChatGPT, OpenAI Auth OIDC,
YouTube frontend and its CDN redirector, Telegram Web and its Bot API,
and a generic Internet 204 endpoint with a second provider as fallback.
API responses must match the expected JSON shape. The Telegram Bot API is
checked via its structured response to a request without a bot token.
No API tokens or account cookies are used. OpenAI and ChatGPT can report
`auth_required` when anonymous access reaches the service; this does not
verify sign-in or a specific account. `doctor` checks direct DNS/TCP/TLS,
direct and VPN public IP responses (only address family is reported), and
the binary WebSocket upgrade used by Telegram Web for MTProto. It does not
open an authenticated Telegram session or send messages.

YouTube media is opt-in. Put a short-lived signed HTTPS `googlevideo.com`
media URL in `~/.config/vpn-manager/media.url` with mode `0600`. `doctor`
requests and validates a range of up to 32 KiB and reports bytes, latency
and estimated throughput. The URL is private. Without it, the media check
is `UNKNOWN`; CDN reachability alone does not demonstrate playback.

Per-check states are `HEALTHY`, `DEGRADED`, `UNAVAILABLE`, `AUTH_REQUIRED`,
`RATE_LIMITED`, `UNKNOWN` and `MISCONFIGURED`. Reasons distinguish explicit
IP/region blocks, Cloudflare challenges,
unavailable endpoints, DNS, TLS, timeouts, rate limits, authentication and
generic forbidden/transport errors. An unexplained 403 is `forbidden`; a
proxy that hides upstream DNS errors may only expose `proxy_error`. Response
bodies, headers, raw provider errors, and subscription URLs are not logged.

The default timer requires two consecutive egress failures of the same
required service and permits one switch attempt per five minutes. It backs
off exponentially. Candidates are tested on temporary loopback ports and
ranked by weighted coverage, latency and the moving failure average.
They must restore a confirmed service without sacrificing an already
reachable required service. Auth errors, API limits, provider 5xx and
failures in local applications do not independently trigger failover.
Both HTTP and SOCKS5 must pass after installing a candidate, or the
previous sing-box/Xray pair is restored. A private transaction file supports
recovery on the next timer tick after interruption. After a successful
restart or manual rollback the cooldown also applies. To configure required
services, weights, confirmations or cooldown, copy
[`policy.example.json`](policy.example.json) to
`~/.config/vpn-manager/policy.json` and keep it at mode `0600`. The Internet
probe is always required. See [architecture](ARCHITECTURE.md).

Only the per-user loopback pair can be changed by automatic failover. The
separate Tailscale/phone policy, nftables, SSH, Docker, and LAN routing are
not part of that transaction. Personal configs, caches and backups stay
under the user's home directory and must never be committed.

## Troubleshooting

- **`AUTH_REQUIRED` or `RATE_LIMITED`:** check accounts and quotas separately;
  inspect `doctor` for independent network results.
- **OpenCode on a phone stops connecting:** run `vpnctl services --json` and
  `opencode service status` locally. Compare the current loopback API,
  advertised HTTPS endpoint and the device's existing pairing. Inspect
  Tailscale Serve and Funnel without modifying any route.
- **nftables is `UNKNOWN`:** check the existing phone-policy service and
  inspect its capture table with your existing authority. A user process
  cannot prove absence when nftables access is denied.
- **Proxy switch reverted or interrupted:** use `vpnctl logs` and
  `vpnctl doctor`. The timer retries pending recovery. Use `vpnctl rollback`
  from a working local session to try the previous pair manually.

## Verify

```sh
python3 -m unittest -v
python3 integration.py --xray /absolute/path/to/verified/xray
sh -n install.sh
sh -n vpnctl
```

The loopback integration test uses real cores and synthetic local endpoints
to exercise bootstrap, switching between both core types, a failed switch
and manual rollback. It uses no subscriptions or host systemd services. The
GitHub Actions workflow runs the tests and verifies the installed units on
Debian 12 and 13.
