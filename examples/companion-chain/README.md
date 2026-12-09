# Companion Chained-Proxy Template (`meow-chain`)

This directory provides a sanitized, production-hardened template for running a
second `meow` instance alongside `homeproxy` on LuCI-less OpenWrt/MiWiFi routers
to implement a **pure dual-provider transit-pool → exit-node** proxy chain with
automatic cross-provider failover.

## Architecture

```text
LAN client -> homeproxy (meow-c :5330) -- main_node = socks5://127.0.0.1:12092
           -> companion (meow-chain :12092 / :23301)
                |
                +-> MATCH -> exit-ss (dialer-proxy: TransitPool)
                               |
                               +-> TransitPool (url-test, interval: 60, tolerance: 120, lazy: false)
                                     |-- PoolA (url-test over subA <=2x, probes exit :18999)
                                     +-- PoolB (url-test over subB <=2x, probes exit :18999)
```

Isolating the two providers into `PoolA` and `PoolB` prevents dead nodes from
one provider from polluting the other, while `TransitPool` (`url-test` with
`tolerance: 120`, or `fallback` for strict primary/standby ordering) provides
sub-60s failover without ever dropping out of chained mode.

## Exit Health Endpoint (`:18999`)

Probing the real exit server instead of `gstatic` verifies actual
`transit -> exit` egress. Avoid `python3 -m http.server` (default listen
backlog is only `5` and logs every probe): run a quiet, high-backlog `204`
responder instead:

```python
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class QuietHealthServer(ThreadingHTTPServer):
    allow_reuse_address = True
    request_queue_size = 128
    daemon_threads = True

class HealthHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _reply(self):
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
    do_GET = do_HEAD = _reply
    def log_message(self, *args):
        return

QuietHealthServer(("0.0.0.0", 18999), HealthHandler).serve_forever()
```

## Files

| File | Target path on router | Mode | Purpose |
| --- | --- | --- | --- |
| `local.env.example` | `/etc/homeproxy/local.env` | `0644` | Registers binary hardlink & `watchdog.sh` process supervision |
| `boot.d/10-meow-chain.sh` | `/etc/homeproxy/boot.d/10-meow-chain.sh` | `0755` | Idempotent ramfs symlink + dropbear key restore & locked cold-boot start |
| `init.d/meow-chain` | `/data/other_vol/meow-chain/init.d/meow-chain` | `0755` | `procd` service script; dynamically watches all active provider files |
| `meow-chain.yaml.example` | `/data/other_vol/meow-chain/meow-chain.yaml` | `0600` | Companion `meow` config with `PoolA` + `PoolB` + `TransitPool` |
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
   12 6 * * * /data/other_vol/meow-chain/update-sub.sh subB
   ```
5. Point `homeproxy`'s `main_node` at a `socks` node (`127.0.0.1:12092`).
