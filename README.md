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

Problems of the server itself always go to standard error. With `-v`, so does
one line for every request that failed or took over a second to connect, which
**names the site**. Requests that went well are never logged.

```
[client] cannot connect to site.example:443: no such name, after 3.1ms
[client] slow to connect to site.example:443: 1.2s
[client] site.example:443 broke: target side: Connection reset by peer (os error 104), 517 bytes up, 0 down, after 80.2ms
[client] udp to site.example:443 failed: no such name
[client] refused: replay of an earlier connection
```

"target side" is the site or the way to it, "client side" the client or the way
to it. "no answer before the client finished" is a site that is slow or stuck, or
a page closed early. "refused" lines are scanners, a wrong key, or an attack.

## Build and test

```sh
cargo build --release --target x86_64-unknown-linux-musl
tests/run.sh [path to the official snell-server]   # as root
```

## License

GPL-3.0-or-later
