# Architecture

The Debian deployment has a per-user proxy and an independent phone exit
contour. The existing VLESS parsers, provider header handling and local
sing-box/Xray pair are retained. The installer only changes allowlisted
user files; it delegates the system-level phone exit to its existing helper.

```mermaid
flowchart LR
    P[Private subscription sources] --> F[Provider fetch and profile parsing]
    F --> C[(Last usable subscription caches)]
    C --> S[Bounded staging probes and scoring]
    B[Live HTTP and SOCKS probes] --> D[Failover policy]
    S --> D
    D -->|Confirmed egress incident| T[Journaled proxy transaction]
    T --> V[User sing-box and optional Xray]
    V --> B
    O[OpenCode native registration and API] --> R[Read-only doctor and services]
    H[Tailscale Serve, Relay, Homelab, routing] --> R
    B --> R
    R -. no input to policy .-> U[Operator]
```

```mermaid
sequenceDiagram
    participant M as Manager
    participant J as Private transaction journal
    participant P as User proxy pair
    M->>P: Stage candidate on temporary loopback ports
    M->>J: Save old pair and old rollback pointer
    M->>P: Replace configuration atomically per file; restart affected units
    M->>P: Validate both HTTP and SOCKS on the deployed pair
    alt Candidate verified
        M->>J: Set previous pair and remove journal
    else Install or verification failed
        M->>P: Restore the previous pair and check listeners
        M->>J: Restore previous pointer; remove journal only after recovery
    end
```

- `profiles.py`: subscription fetch, VLESS decoding, profile safety, atomic
  private JSON writes, and core-specific config rendering. A failed fetch
  never deletes the last usable cache.
- `runtime.py`: temporary loopback cores, configuration validation, live
  proxy probes, transactions and crash recovery. Existing mixed listener
  and Xray ports are derived from the active pair, with bootstrap defaults
  only when no pair exists. Custom TUN/routing files are refused.
- `health.py` and `diagnostics.py`: endpoint response validation, transport
  context, read-only host integrations and dynamic OpenCode port discovery.
  Reports omit response content, registered host names, and IP addresses.
- `policy.py`: required services, service weights, confirmation count, and
  egress-only incident classification. `manager.py` schedules checks, ranks
  candidates, limits concurrency, and runs the CLI.
- State lives under `~/.config/vpn-manager`. `stats.json` keeps up to 240
  observations; `verified.json` contains the last verified pair. Writes are
  serialized by an advisory file lock. Events use the user journal and
  inherit its normal size and rotation limits.

Confirmed incidents are specific to a service and consecutive observations.
An independent staged candidate must restore a confirmed service while
preserving reachable required services. Its advertised coverage is verified
again on both deployed proxy protocols. Provider 5xx, rate limits, auth
failures, OpenCode, and local platform checks do not trigger switching.
`UNKNOWN` and malformed API payloads do not independently justify a switch.
