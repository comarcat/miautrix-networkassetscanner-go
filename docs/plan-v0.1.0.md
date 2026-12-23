# mnas-go 0.1.0 — plan

**Owner decisions (2026-12-22):** Go port of the `mnas` CLI engine inside `src/Miautrix.NetworkScanner.Cli.Go`, AGPL-3.0, stateless (parameters in, JSON/XML out), no licensing or tier limits, multi-LAN/VLAN through routed ranges. First goal: answer the three requests of the OpenRMM maintainer in [#412](https://github.com/openrmm-project/openrmm/issues/412#issuecomment-7975343977): (1) do `SendARP`, `IcmpSendEcho` and `GetIpNetTable2` work under a virtual service account with a restricted service SID; (2) how long a `SendARP` sweep of a /24 takes and what concurrency stays reliable; (3) how Defender reacts to ICMP and TCP connect at 100 probes/s and above. Lab: 8 VLANs of /24, routed.

## Decisions

1. Binary `mnas-go`; Go module path `github.com/comarcat/miautrix-network-asset-scanner/src/Miautrix.NetworkScanner.Cli.Go`; Go 1.27.
2. Dependencies: standard library, `golang.org/x/sys`, `golang.org/x/time/rate`, `golang.org/x/net` (Linux ICMP only). Nothing else without the architect's approval. CLI parsing with the standard `flag` package.
3. Windows APIs live in `*_windows.go` files; every package must also build for `linux/amd64` (`GOOS=linux go build ./...`). ARP probing and the `service` command are Windows only; on Linux they return a clear "not supported on this OS" error.
4. Address rules follow the RFC: private ranges only, `/22` maximum per range, IPv6 never swept.
5. Output follows `docs/output-format.md` exactly; XML is attribute-centric.
6. Tests never touch the network beyond `127.0.0.1` (with the hidden `--dev-allow-loopback` flag) and never need administrator rights. Windows-only tests skip on other OSes.
7. Nothing is written to disk except `--out` and the service output folder.
8. Branch `feat/go-cli-0.1.0`; each task is a local branch merged with `git merge --no-ff` after review. Nothing is pushed.
9. `internal/model` holds plain Go types with no `json`/`xml` tags. `internal/output` owns serialization: it builds JSON and XML view structs from the model, flattens the `host` and `options` blocks into root attributes for XML, joins lists into comma-separated attributes, and formats times. Times are `time.Time` in the model and are written as UTC RFC 3339 with milliseconds.
10. Errors: global errors live in the document's top-level `errors`; range and host errors live in their range's `errors`, with `scope` (`range` or `host`) and `target`. Hosts carry no error list of their own.
11. `cmd/mnas-go` passes a `context.Context` cancelled on Ctrl+C (`signal.NotifyContext`) to every command.

## Tasks

| ID | Task | Depends on | Done when |
|---|---|---|---|
| GO-T0 | Skeleton: `go.mod`, `cmd/mnas-go` with subcommand dispatch, `version`, exit codes, shared result types in `internal/model` matching `docs/output-format.md`, `build.sh` (windows/linux, amd64/arm64) | — | Gate passes; `mnas-go version --format xml` matches the spec |
| GO-T1 | `internal/targets`: parser ported with its tests, address rules, `/22` cap, exclusions, targets file | T0 | Ported and new table tests pass |
| GO-T2 | `internal/netif` + `internal/neighbors`: interfaces, best interface per range, onlink/routed, neighbor table | T0 | Tests with fake data; real output on the dev machine |
| GO-T3 | `internal/probe` + `internal/pipeline`: ARP, ICMP, TCP, DNS, global rate limit, concurrency, retries, per-host errors, refusal ratio and `suspect` | T0 | Tests against 127.0.0.1 listeners; rate limiter test within 10 % |
| GO-T4 | `internal/classify`: OUI CSV loader, `Fingerprinting` rules, private MAC, identity within a scan | T0 | Same results as `mnas` on the fixture |
| GO-T5 | `internal/output`: JSON and XML writers, redaction, golden files | T0 | Golden tests for every document in the spec |
| GO-T6 | Commands `interfaces`, `neighbors`, `scan` wired end to end | T1–T5 | `scan 127.0.0.1 --dev-allow-loopback` e2e test; `--help` for every command |
| GO-T7 | `bench arp`, `bench rate`, Defender events and versions | T6 | Runs on the dev machine; output matches the spec |
| GO-T8 | `service install/start/status/uninstall` with virtual account and restricted SID | T6 | A `scan` and a `bench arp` run as the service and record the token |
| GO-T9 | Lab validation on the 8 VLANs, `docs/wineval-results.md`, draft comment for #412, local tag `go-v0.1.0` | T7, T8 | Owner reviews the results and the draft |

Tracking: ITFlow project 6, one ticket per task, with start/end times and execution duration noted on each ticket.
