# portscan

[![CI](https://github.com/antonocik/portscan/actions/workflows/ci.yml/badge.svg)](https://github.com/antonocik/portscan/actions/workflows/ci.yml)

A TCP connect scanner in Rust: port ranges, timeouts, a worker pool, service names
and JSON output. No dependencies, no raw sockets.

```
$ portscan 127.0.0.1 --ports 36532-36534 --all --timeout 300ms
127.0.0.1: 3 port(s) scanned, 1 open, 2 closed, 0 filtered

PORT    STATE     SERVICE
36532   closed    -
36533   open      -
36534   closed    -
```

## Install

```bash
cargo build --release
./target/release/portscan --help
```

## Usage

```bash
portscan <host> [options]

  --ports SPEC     80 | 22,80,443 | 1-1024 | 22,80,1000-1010   (default 1-1024)
  --timeout DUR    500ms | 2s | 1m | 250                       (default 500ms)
  --concurrency N  worker threads                              (default 64, max 512)
  --all            also print closed and filtered ports
  --json           machine readable output
```

```bash
portscan 127.0.0.1 --ports 22,80,443
portscan example.com --ports 1-1024 --timeout 1s --json | jq '.ports[] | select(.state=="open")'
```

Output is one line per open port by default, because a 1024-port scan that prints
1024 lines is not a report. `--all` is there when you want the whole picture.

### Exit status

`0` whenever the scan completed, whether or not anything was open — this is a
reporting tool, not a check. `1` for a bad port spec, bad timeout, or a missing host.

## How it scans

Each port is one `TcpStream::connect_timeout` call against every address the host
resolves to. A completed handshake is `open`, `ConnectionRefused` is `closed`, and
anything else (timeout, unreachable, permission denied) is `filtered`.

Ports are pulled from a shared queue by N worker threads using `std::thread::scope`,
so there is no unsafe code and no thread handles to leak.

## Read this before you scan something

- **It is a connect scan.** It completes the TCP handshake, so every probe is logged
  by the target. It is not stealthy and is not meant to be.
- **Only scan hosts you own or have written permission to test.** Scanning other
  people's infrastructure is illegal in most jurisdictions.
- **No service detection.** Port numbers are mapped to conventional names (`443` →
  `https`); nothing is sent to the service to prove what it is.
- **No UDP, no SYN scan, no OS fingerprinting.** Those need raw sockets and root,
  which is a different tool with different risks.
- **A `filtered` result is not proof of a firewall.** It just means the probe did
  not get a clear answer in time.

## Layout

```
src/lib.rs    port and duration parsing, probing, the worker pool, service names
src/main.rs   argument handling, table and JSON output
tests/cli.rs  runs the built binary against a real listener in the test process
```

## Tests

```bash
cargo test
```

20 tests. The integration tests bind a real `TcpListener` on `127.0.0.1:0` and scan
it, so the open/closed paths are exercised against the kernel rather than mocked.
Parsing is covered separately, including the cases people actually get wrong:
backwards ranges, port 0, duplicates, and `70000`.

## License

MIT.
