# Companion Chained-Proxy Template (`meow-chain`)

This directory provides a sanitized, production-hardened template for running a
second `meow` instance alongside `homeproxy` on LuCI-less OpenWrt/MiWiFi routers
to implement a **transit-pool → exit-node** proxy chain with automatic failover
to direct exit when all transit relays are down.

## Architecture

```text
LAN client -> homeproxy (meow-c :5330) -- main_node = socks5://127.0.0.1:12092
           -> companion (meow-chain :12092)
                |
                +-> IN-PORT -> exit-ss (dialer-proxy: TransitFallback)
                                  |
                                  +-> TransitFallback (fallback, probes exit health URL)
                                        |-- 1. TransitPool (url-test over subA file provider)
                                        +-- 2. DIRECT (automatic failover to direct exit)
```

Routing listeners directly via `IN-PORT` to `exit-ss` (whose `dialer-proxy` is
`TransitFallback`) preserves `dialer-proxy` semantics while allowing automatic
failover from the transit pool to `DIRECT` when every transit node fails the
exit health check.

## Files

| File | Target path on router | Mode | Purpose |
| --- | --- | --- | --- |
| `local.env.example` | `/etc/homeproxy/local.env` | `0644` | Registers binary hardlink & `watchdog.sh` process supervision |
| `boot.d/10-meow-chain.sh` | `/etc/homeproxy/boot.d/10-meow-chain.sh` | `0755` | Idempotent ramfs symlink + dropbear key restore & locked cold-boot start |
| `init.d/meow-chain` | `/data/other_vol/meow-chain/init.d/meow-chain` | `0755` | `procd` service script; dynamically watches all active provider files |
| `meow-chain.yaml.example` | `/data/other_vol/meow-chain/meow-chain.yaml` | `0600` | Companion `meow` config with `TransitPool` + `TransitFallback` |
| `subs.conf.example` | `/data/other_vol/meow-chain/subs.conf` | `0600` | Subscription URLs, provider filters, DoH endpoints (kept out of crontab) |
| `update-sub.sh` | `/data/other_vol/meow-chain/update-sub.sh` | `0755` | Provider updater (proxy-first + direct fallback, DoH pinning, Lua JSON filter-aware reconcile, public-IPv4 `ipset` seeding) |
| `check.sh` | `/data/other_vol/meow-chain/check.sh` | `0755` | Single-flight health probe & 3-stage recovery ladder (`delay` probe -> restart -> sub refresh) |
| `dot-resolve.lua` | `/data/other_vol/meow-chain/dot-resolve.lua` | `0644` | Lua 5.1 DoH A-record resolver with HTTP status circuit breaker & chunked-transfer support |

## Quick Setup

1. Create `/data/other_vol/meow-chain/{bin,init.d}` and hardlink the `meow`
   binary from `/data/other_vol/bin/meow` (on the same filesystem: `ln -f`).
2. Copy the files per the table above, replace every `<...>` placeholder in
   `meow-chain.yaml` and `subs.conf`, and lock down permissions (`chmod 600`
   on `meow-chain.yaml` and `subs.conf`).
3. Validate the config before starting:
   ```sh
   /data/other_vol/meow-chain/bin/meow -f /data/other_vol/meow-chain/meow-chain.yaml -d /data/other_vol/meow-chain -t
   ```
4. Add cron entries (zero secrets in crontab):
   ```cron
   */5 * * * * /data/other_vol/meow-chain/check.sh
   7 6 * * * /data/other_vol/meow-chain/update-sub.sh subA
   ```
5. Point `homeproxy`'s `main_node` at a `socks` node (`127.0.0.1:12092`).
