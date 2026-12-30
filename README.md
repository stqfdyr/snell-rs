# snell-rs

A Snell v6 server for Linux. It speaks the same wire format as the official
snell-server 6.0.0, so Surge and sing-box connect to it unchanged.

- TCP with connection reuse and Fast Open, and UDP
- Refuses replayed traffic, also after a restart
- Keeps clients away from this machine and private networks unless told otherwise
- Uses less CPU and memory than the official server

It supports `mode = default` only. [DESIGN.md](DESIGN.md) lists every
difference from the official server, and the known limits.

## Build

```sh
cargo build --release --target x86_64-unknown-linux-musl
```

The result is one static binary that runs on any x86-64 Linux, glibc or musl.

## Configure

`/etc/snell-rs/snell.conf`, readable by root only:

```ini
[snell-server]
listen = 0.0.0.0:7000, [::]:7000
psk = <12 to 255 bytes>
```

| Option | Default | |
|---|---|---|
| `listen` | required | One or more `address:port`, separated by commas |
| `psk` | required | `openssl rand -hex 16` makes a good one |
| `mode` | `default` | No other value is accepted |
| `dns` | `/etc/resolv.conf` | Resolver IP addresses, separated by commas |
| `dns-ip-preference` | `default` | `prefer-ipv4`, `prefer-ipv6`, `ipv4-only` or `ipv6-only`; `default` prefers IPv6. `ipv-preference` is the same option |
| `ipv6` | `true` | `false` connects to IPv4 targets only |
| `allow-private` | `false` | `true` lets clients reach this machine and private networks. Not an official option |

The server refuses to start on an option it does not support.

## Run

With systemd, use [dist/snell-rs.service](dist/snell-rs.service). By hand:

```sh
STATE_DIRECTORY=/var/lib/snell-rs snell-rs -c snell.conf
```

TCP Fast Open saves clients that use it one round trip per new connection. The
kernel allows it for outgoing connections only, until told otherwise:

```sh
echo 'net.ipv4.tcp_fastopen = 3' > /etc/sysctl.d/90-tcp-fastopen.conf
sysctl --system
```

Replay records are kept in `STATE_DIRECTORY`, at most 4 MB. `-v` logs why each
failed connection ended. To change the configuration, restart the server.

## Test

```sh
tests/run.sh [path to the official snell-server]
```

With the path, the tests that both servers must pass also run against the
official one. The DNS tests listen on port 53 of a loopback address and need
root.

## License

GPL-3.0-or-later
