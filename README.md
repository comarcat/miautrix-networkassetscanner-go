# mnas-go — Miautrix Network Asset Scanner, Go CLI

`mnas-go` is the Go port of the `mnas` scan engine. It discovers devices on private networks from a Windows host **without administrator rights or raw sockets** (ARP through `SendARP`, ICMP through `IcmpSendEcho`, TCP connect, reverse DNS, OUI vendor and device-type classification) and prints the results as **JSON or XML**.

It is also the test harness for the Windows host evaluation of the OpenRMM Network module RFC ([openrmm-project/openrmm#412](https://github.com/openrmm-project/openrmm/issues/412)): it measures `SendARP` sweeps, probe rates, Defender reactions, and running under a virtual service account with a restricted service SID.

- **Version:** 0.1.1, tag [`go-v0.1.1`](https://github.com/comarcat/miautrix-networkassetscanner-go/tree/go-v0.1.1) (previous: [`go-v0.1.0`](https://github.com/comarcat/miautrix-networkassetscanner-go/tree/go-v0.1.0)). Windows evaluation results are in [`docs/wineval-results.md`](docs/wineval-results.md)
- **License:** GNU AGPL-3.0 (see `LICENSE`).
- **Origin:** split from `miautrix-network-asset-scanner` (`src/Miautrix.NetworkScanner.Cli.Go`) with its full history.
- **Stateless:** nothing is stored. Everything comes in as command-line parameters and goes out on stdout or to `--out`.
- **Scope:** private ranges only (RFC 1918 and IPv6 ULA). Public, CGNAT, loopback, link-local, multicast, `0.0.0.0/8` and `169.254.169.254` are refused. Use it only on networks you are authorized to scan.

## Build

Requires Go 1.27 or later.

```bash
go build -o dist/mnas-go.exe ./cmd/mnas-go     # Windows
GOOS=linux GOARCH=amd64 go build -o dist/mnas-go ./cmd/mnas-go
```

## Gate

Must pass before any task is marked done:

```bash
test -z "$(gofmt -l .)" && go vet ./... && go test ./...
```

## Quick start

```bash
mnas-go version
mnas-go interfaces --format json
mnas-go neighbors --format xml
mnas-go scan 10.0.10.0/24 10.0.20.0/24 --ports 22,80,443,445,3389 --rate 100 --format json --out scan.json
mnas-go bench arp 10.0.10.0/24 --concurrency 8,16,32,64,128 --format json
mnas-go bench rate 10.0.20.0/24 --rates 100,200,500 --ports 22,80,443 --format xml
```

Vendor names need the IEEE OUI list. Download it once and pass it with `--oui-file`:

```bash
curl -o oui.csv https://standards-oui.ieee.org/oui/oui.csv
mnas-go scan 10.0.10.0/24 --oui-file oui.csv
```

## Documentation

| File | Contents |
|---|---|
| `docs/cli.md` | Commands, flags and exit codes |
| `docs/output-format.md` | JSON and XML output, field by field |
| `docs/plan-v0.1.0.md` | Scope, decisions, tasks and acceptance criteria for 0.1.0 |
| `docs/porting-map.md` | Which C# file of `mnas` each Go package comes from |
