# Changelog

## 0.2.0

- `-v` now tells what went wrong: the target, which side broke the connection,
  how long it took and how much was transferred. New: slow connections and
  answers, targets that close without answering, lost UDP packets, moments when
  the server was stuck, and an hourly summary. See "Log" in the README.
- Logging can no longer stall the server when nobody reads the log, and
  scanners cannot flood it.
- The version is logged on start.

## 0.1.0

First version: Snell v6 `default` mode, TCP with connection reuse, UDP.
