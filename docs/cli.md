# mnas-go CLI reference (0.1.0)

```
mnas-go <command> [arguments] [flags]
```

Flags use the Go `flag` syntax (`--name value` or `--name=value`). Every command that prints results takes `--format json|xml` (default `json`) and `--out <path>` (default stdout). Diagnostics go to stderr, never to stdout.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success (a scan that finds no host is still a success) |
| 1 | Unexpected internal error |
| 2 | Usage or validation error, including a target refused by the address rules |

## Address rules (all commands that take targets)

- Allowed: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`.
- Refused: public addresses, `100.64.0.0/10` (CGNAT), `127.0.0.0/8`, `169.254.0.0/16` (includes `169.254.169.254`), `224.0.0.0/4`, `255.255.255.255`, `0.0.0.0/8`, IPv6 loopback, link-local and multicast.
- A CIDR range may not be larger than `/22` (1 024 addresses). IPv6 is never swept: IPv6 targets must be single addresses.
- The hidden flag `--dev-allow-loopback` allows `127.0.0.0/8`, for local tests only. It is not listed in `--help`.

## Target syntax

Each target is one of: a single IPv4 address (`10.0.10.5`), a CIDR (`10.0.10.0/24`), a range (`10.0.10.1-10.0.10.50`) or a single IPv6 address. Targets are separated by spaces, commas or semicolons, and may also come from `--targets-file <path>` (one or more per line, `#` starts a comment). Duplicates are removed. For CIDRs of /30 and larger, the network and broadcast addresses are skipped.

## Commands

### `mnas-go version`
Prints `mnas-go 0.1.0 (<os>/<arch>, <go version>)`. With `--format json|xml`, prints the same as a document. Takes `--out` like every other command. `mnas-go <command> --help` prints that command's usage on stdout and exits 0.

### `mnas-go interfaces`
Lists the host's network interfaces: name, index, MAC, type, up/down, IPv4 addresses with prefix, gateways. Shows which LANs/VLANs the host has an address in.

### `mnas-go neighbors [--interface <name|index>]`
Reads the host's neighbor table (Windows `GetIpNetTable2`, Linux `/proc/net/arp`) without sending any probe.

### `mnas-go scan <targets...>`

| Flag | Default | Meaning |
|---|---|---|
| `--targets-file` | none | Read more targets from a file |
| `--exclude` | none | Addresses, ranges or CIDRs to skip (same syntax as targets) |
| `--methods` | `arp,icmp,tcp,dns` | Probes to run. ARP runs only on ranges the host has an address in (on-link) and only on Windows |
| `--ports` | `22,23,53,80,135,139,443,445,3389,8080,8443,9100` | TCP connect ports |
| `--rate` | `100` | Maximum probes per second, across all methods and ranges |
| `--concurrency` | `64` | Maximum hosts probed at the same time |
| `--timeout` | `1000ms` | Per-probe timeout (Go duration) |
| `--tcp-timeout` | automatic | TCP connect timeout. On Windows, the automatic value is at least `2500ms` because the Windows TCP stack retries refused connections (RST) for about 2 seconds; elsewhere it matches `--timeout`. An explicit positive duration is used as supplied. |
| `--retries` | `1` | Extra attempts for ICMP and ARP |
| `--oui-file` | none | IEEE `oui.csv` for vendor names |
| `--refusal-threshold` | `0.8` | Flag a routed range when refusal-only hosts make up this fraction or more of refusal-only plus unanswered hosts (and at least `--refusal-min` of them) |
| `--refusal-min` | `8` | Minimum number of refusal-only hosts required before a routed range can be flagged; must be at least `1` |
| `--all` | false | Also list addresses that did not answer |
| `--redact` | false | Replace IPs, MACs, host names and interface names with placeholders, for posting results publicly |
| `--format`, `--out` | `json`, stdout | Output |

**Multi-LAN / multi-VLAN.** Pass several ranges in one run. Each range is matched to the interface that reaches it: `onlink` if the host has an address inside the range, otherwise `routed` (the interface of the best route). On-link ranges use ARP, ICMP, TCP and DNS; routed ranges use ICMP, TCP and DNS. Results are grouped by range.

**Liveness.** A host is alive when ARP resolves its MAC, ICMP answers, or a TCP port is open or actively refuses the connection. A refusal alone on a routed range can come from a firewall; see `--refusal-threshold` and `--refusal-min`.

TCP ports are probed one after another per host. On Windows, a mostly silent `/24` at concurrency 64 with the 12 default ports takes about 2 minutes. The output reports the effective TCP connect timeout as `tcpTimeoutMs`, even when no TCP probe runs.

A failure on one host is recorded as an error with `scope="host"` in its range's `errors` and never stops the scan.

### `mnas-go bench arp <cidr>`
Measures `SendARP` (Windows only) over an on-link range.

| Flag | Default | Meaning |
|---|---|---|
| `--concurrency` | `8,16,32,64,128` | Concurrency levels to try, one run each |
| `--repeat` | `1` | Runs per level |
| `--timeout`, `--tcp-timeout`, `--format`, `--out`, `--redact` | | As in `scan` |

Before each run it reads the neighbor table as a baseline, and reports for each run: total duration, addresses found, baseline entries missed, timeouts, and the average and 95th-percentile call time.

### `mnas-go bench rate <targets...>`
Sends ICMP echo and TCP connect probes at each rate and reports what the host and its security software did.

| Flag | Default | Meaning |
|---|---|---|
| `--rates` | `100,200,500` | Probes per second to try |
| `--ports` | `22,80,443,445,3389` | TCP ports |
| `--methods` | `icmp,tcp` | |
| `--events` | `true` | On Windows, collect `Microsoft-Windows-Windows Defender/Operational` events written during each run, plus the Windows and Defender versions |
| `--timeout`, `--tcp-timeout` | | TCP uses its own automatic or explicit timeout; ICMP keeps `--timeout` |
| `--format`, `--out`, `--redact` | | As in `scan` |

The output's `tcpTimeoutMs` is the effective TCP connect timeout, including when the selected methods contain only ICMP.

### `mnas-go service <install|start|status|uninstall>` (Windows only)
Runs a command as a Windows service under a virtual account with a restricted service SID, the way the OpenRMM probe would run. `install` needs an elevated prompt; the service itself never runs elevated.

| Subcommand | Flags | Does |
|---|---|---|
| `install` | `--name` (default `mnas-go-eval`), `--out-dir` (default `C:\ProgramData\mnas-go\out`), `--args "<mnas-go command line>"` | Creates the service with account `NT SERVICE\<name>`, demand start, `sc sidtype <name> restricted`, and grants that service SID modify rights on `--out-dir` only |
| `start` | `--name`, `--wait` (default `10m`) | Starts the service, waits for it to finish, prints where the result file is |
| `status` | `--name` | Service state, account, SID type |
| `uninstall` | `--name` | Stops and deletes the service. The output folder is kept |

When running as a service, `mnas-go` executes `--args` once, writes the result to `<out-dir>/<name>-<UTC timestamp>.<json|xml>`, records the process token (user SID, restricted or not, elevated or not) in the result, and stops. It writes a completion marker to `<out-dir>/<name>.last.json` with the start and completion times, exit code, result path and log path; `service start` and `service status` read this marker. The fallback log under `%ProgramData%\mnas-go` may not be writable by the restricted service SID.
