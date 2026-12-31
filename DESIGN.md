# Design

A Snell v6 server for Linux: `default` mode, TCP with connection reuse, UDP
over TCP. One process, one thread, one key.

## What it promises

Code exists to keep one of these promises or because the user asked for it.

1. Data arrives intact, and a transfer that broke does not look complete.
2. Someone without the key cannot stall, fill up or stop the service, and
   learns nothing from probing it.
3. Clients that work with the official server work here, with the same
   configuration file.
4. Nothing a user can feel is worse than on the official server: latency,
   speed, connection reuse, TCP Fast Open, CPU and memory.

Not planned: routing rules, hot reload, a control interface, traffic
statistics, multiple users, older protocol versions, other v6 modes.

## Layout

| Module | Job |
|---|---|
| `proto` | The wire format. Bytes in, bytes out: no sockets, clock or randomness |
| `buffer` | Large buffers shared by connections, borrowed only while data moves |
| `config` | Reads `snell.conf` |
| `handshake` | Replay records, and the list of unauthenticated connections |
| `inbound` | Records coming from the client |
| `relay` | Moves data between the client and the target |
| `dial` | Resolves names, refuses private addresses, connects |
| `udp` | UDP sessions |
| `journal` | Decides what is worth a log line |
| `server` | Listens, authenticates, dispatches requests |

`unsafe` is denied, except for the one call that turns on TCP Fast Open, which
no safe wrapper offers. Panics unwind, so a bug in one connection ends that
connection only.

## Behaviour that differs from the official server

Measured against the official 6.0.0. The wire format is identical; only what
the server decides on its own differs. `tests/server/same.rs` is what both
must do, `tests/server/better.rs` covers this table.

| Situation | Official | Here |
|---|---|---|
| Replay after a restart | Accepted, contacts the target again | Refused: used salts are stored on disk |
| Bytes from someone without the key | Closed as soon as the first record header is complete, which reveals its length | No answer; closed after a random 10 to 30 s, whatever was sent |
| No handshake | Closed after exactly 10 s | As above |
| Upload tampered with, reset, or cut inside a record | The target sees a normal end | The target sees a reset |
| Target resets, command 1 | Looks like a normal end | Ends in the middle of a record |
| IPv6 address of a name refuses | Fails | Tries IPv4, and the other way round |
| DNS never answers the IPv6 query | Connects after 5 to 34 s | Uses IPv4 after 50 ms |
| DNS fails once in a UDP session | That name stays dead for the session | The next packet asks again |
| Slow client on command 1, target done | Drops what the client has not read yet | Waits up to 5 min for the client to finish |
| Target does not answer | Fails after 135 s | Fails after 10 s |
| Targets on this machine or a private network | Allowed | Refused unless `allow-private = true`; includes every address routed to this machine, public ones too, since reaching them from inside bypasses the firewall |
| TCP Fast Open | At most 5 connections in that state at once | 256: a web page opens dozens together |
| Idle connection, dead peer | Noticed after about 70 s; an outage of 10 s can also end it | About 4 min, so short outages are survived |
| UDP request with more data in the same record | Closed | The extra data is ignored; no client sends any |
| Reused connection waiting for a request | Closed after 180 s | 300 s, longer than clients keep it, so they never pick one that is closing |
| One side finished, the other silent | Kept for over 20 min | Closed after an hour |
| UDP session without packets | Kept for over 20 min | Closed after 5 min |

A tunnel that is open on both sides is never closed for being idle. TCP
keepalive probes after a minute of silence, like the official server, and
notices a dead peer after about 4 minutes, or the kernel's
retransmission limit after about 15 when data was on its way.

## Decisions worth remembering

Numbers are from the lab machine, one core, without VAES.

- **No rate limit on handshakes.** A connection without the key costs about
  40 µs of CPU, against 50 µs on the official server. A limit would also hit
  real clients, because nothing tells them apart before the key derivation has
  run.
- **At most 4096 unauthenticated connections**, or a quarter of the file
  descriptors. Beyond that the oldest is dropped: a real client authenticates
  within one round trip, so the oldest are the silent ones.
- **Static musl binary.** As fast as the glibc one, smaller peak memory, and it
  runs on Alpine too.
- **One thread.** One core carries several Gbit/s, far more than the links this
  is meant for.
- **Reads of at most 64 KB.** Compared with 256 KB: 4 % less CPU at 450 Mbit/s,
  7 to 10 % more above several Gbit/s, and two thirds of the peak memory.
- **A busy connection yields after every large batch.** Without this, four
  unlimited downloads made every other connection wait 60 ms, against 3 ms on
  the official server; now it is 0.3 ms, at no measurable CPU cost. The same
  holds for floods from people without the key, over TCP and UDP.
- **Names are looked up as they are.** Real sites use names that are not valid
  host names, such as `a_b.example.com`.
- **Routes are asked for over netlink by hand, about 50 lines.** The shorter
  way, connecting a UDP socket and seeing whether it gets the target's own
  address, misses second IPv4 addresses and IPv6 prefixes routed here. The
  netlink crates add 5 to 14 crates for this single question.
- **The log answers whose fault it was.** With `-v`, each request that failed or
  was slow gets one line with the target, the side that broke, the time and the
  bytes. Successful requests are only counted, because a line for each would
  record everything the user visits and push the useful lines out.
- **"Slow" is one second to connect, three to answer.** The kernel resends a lost
  SYN after one second, so reaching it means that something was lost or did not
  answer in time.
- **Logging cannot hurt the service.** People without the key get at most 5 lines
  a minute, replayed or malformed connections another 5, clients 60. When nobody reads the log and the pipe is full, lines are
  dropped, because waiting would stop the only thread.
- **Buffers are borrowed only while data moves.** An idle connection costs about
  5 KB, against 12 KB for the official server.

## Known limits

- The protocol has no timestamp and no forward secrecy, and the key derivation
  runs before the client is authenticated. Only a protocol change could fix
  these.
- Replay records keep the last 262,144 to 524,288 connections. Older traffic
  can be replayed.
- Replay records are not forced to disk one by one. A power failure can lose
  the last half minute or so.
- A client that closes its connection between two records, without an end
  marker, looks like a normal end to the target. With command 1 clients do this
  routinely. With command 5 it could be treated as an error, but only once it is
  known that Surge always sends the marker.
- When the server itself is stopped, both sides of its connections see a normal
  close.
- `/etc/resolv.conf` is read at startup only.
- `egress-interface` and the `unshaped` and `unsafe-raw` modes are refused.

## Dependencies to watch

Checked on 2026-12-31: `cargo audit` reports nothing. Run it again before every
release. A newer version alone is no reason to change any of these.

| Crate | Concern | Why it stays | Replace when |
|---|---|---|---|
| `ring` | No release since 0.17.14, March 2025 | `aws-lc-rs`, the active alternative, was faster without a speed limit but used more CPU at 450 Mbit/s down (0.70 of the official server against 0.59), and made the binary almost three times as large. Measured on the prototype, with VAES | It has a security problem that is not fixed. Four files use it |
| `argon2` 0.5, `blake2` 0.10 | One major version behind 0.6 and 0.11, released August 2026 | The new versions cost 5 % more user CPU per new connection and bring nothing needed here | The old versions no longer get security fixes |
| `hickory-resolver` | Accounts for 86 of the 103 crates in the binary | The system resolver has no cache and cannot use the servers from `dns`; writing our own is what went wrong in an earlier project | A bug here affects users and is not fixed upstream |
| `once_cell` | Not used by our code | `hickory` 0.26.4 does not link without it (hickory-dns issue 4312) | Remove it with the first 0.26 release after 0.26.4: the fix, pull request 4315, was merged on 2026-12-14 |

## Changing it

Reasons to change the code: a promise is broken, the user hits a problem, the
user wants a feature, or a dependency or the toolchain has a security problem.

Before a change is done, `tests/run.sh <official snell-server>` passes. For
changes on the data path, compare CPU cycles per byte with the official server
on the lab machine; that benchmark is not part of this repository.
