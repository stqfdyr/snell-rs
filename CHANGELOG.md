# Changelog

## 0.2.0

- `-v` tells what went wrong: the site, which side broke the connection, why,
  after how long and how much was transferred. Slow connections, sites that close
  without answering and UDP that could not be sent are logged too.
- Logging can no longer stall the server when nobody reads the log, and scanners
  cannot flood it.
- A download cut short because the network to the site died is no longer passed
  off as complete.
- On a server without IPv6, a site whose IPv4 address does not answer is reported
  as timed out, not as an unreachable network, and one failed DNS query no longer
  breaks a UDP target for the whole session.

## 0.1.0

First version: Snell v6 `default` mode, TCP with connection reuse, UDP.
