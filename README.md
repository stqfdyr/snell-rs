# snell-rs

A Snell v6 server for Linux, wire compatible with the official snell-server
6.0.0: TCP with connection reuse and Fast Open, and UDP. Only `mode = default`
is supported. Tested with sing-box; not yet with Surge.

[DESIGN.md](DESIGN.md) lists the differences from the official server and the
known limits.

## Install

One static binary for any x86-64 Linux, Alpine included:

```sh
curl -fL https://github.com/stqfdyr/snell-rs/releases/latest/download/snell-rs-x86_64-linux-musl.tar.gz | tar xz
install snell-rs-x86_64-linux-musl/snell-rs /usr/local/bin/
```

The archive also has a systemd unit, `snell-rs.service`. By hand:

```sh
mkdir -p /var/lib/snell-rs   # replay records, at most 4 MB
STATE_DIRECTORY=/var/lib/snell-rs snell-rs -c /etc/snell-rs/snell.conf
```

## Configure

An official `snell.conf` works as it is, unless it uses an option missing here:
the server then refuses to start. Keep the file readable by root only.

```ini
[snell-server]
listen = 0.0.0.0:7000, [::]:7000
psk = <12 to 255 bytes, for example from: openssl rand -hex 16>
```

| Optional | Default | |
|---|---|---|
| `dns` | `/etc/resolv.conf` | Resolver addresses, separated by commas |
| `dns-ip-preference` | `default` | `prefer-ipv4`, `prefer-ipv6`, `ipv4-only`, `ipv6-only` |
| `ipv6` | `true` | `false`: IPv4 targets only |
| `allow-private` | `false` | `true`: clients may reach this machine and private networks |

Fast Open also needs `sysctl net.ipv4.tcp_fastopen=3`.

## Log

Everything goes to standard error: `journalctl -u snell-rs` with the systemd
unit. By default only the state of the server itself is logged, never clients or
targets. With `-v` every request that failed or was slow gets one line, **which
names the site**; requests that went well are never logged.

| Line | Look at |
|---|---|
| `site:443 not connected: … after 10.0s (dns 3.1ms)` | The site, or DNS if the reason says so |
| `site:443 slow to connect: 1.2s (dns 1.1s), using 192.0.2.1` | DNS if it took most of the time, otherwise the route to that address |
| `site:443 slow to answer: 4.2s after the last data` | The site, or the route to it |
| `site:443 broken: target side: …` | The site closed or lost the connection |
| `site:443 broken: client side: …` | The client, or the line between it and the server |
| `site:443 broken: target closed without answering …` | The site, or a client that gave up waiting |
| `bad data from the client: …` | A broken client, or someone changing the data on its way |
| `lost the client: …` | The client's network changed or went away while the connection was idle |
| `udp site:443 dropped: …`, `udp session ended …` | UDP that could not be sent, or got no answer |
| `udp failed on this server: …` | The server, for example out of file descriptors |
| `no valid key: authentication failed …` | Scanners, or a client with the wrong key |
| `no valid key: closed before …`, `did not authenticate in time` | Scanners, or a client that opened a connection without using it |
| `malformed: …` | The key is right: a client that speaks another version, or someone sending recorded data back |
| `replayed: …` | Someone recorded a real connection and sent it again. Refused, and the target is not contacted |
| `the server or the machine was stuck for 0.4s` | The server: everything waited that long |
| `last hour: 812 requests (3 slow, …) …` | Whether failures are rare, and whether memory grows |

Lines about one connection start with the same `[address:port]`. A line speed
that is merely low is not logged; `ss -ti` shows it while it lasts.

## Build and test

```sh
cargo build --release --target x86_64-unknown-linux-musl
tests/run.sh [path to the official snell-server]   # as root
```

## License

GPL-3.0-or-later
