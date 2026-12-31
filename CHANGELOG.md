# Changelog

## 0.2.0

- `-v` tells what went wrong: the site, which side broke the connection, why,
  after how long and how much was transferred. Slow connections, sites that close
  without answering and UDP that could not be sent are logged too.
- Logging can no longer stall the server when nobody reads the log, and scanners
  cannot flood it.
- A download cut short because the network to the site died is no longer passed
  off as complete.

## 0.1.0

First version: Snell v6 `default` mode, TCP with connection reuse, UDP.
