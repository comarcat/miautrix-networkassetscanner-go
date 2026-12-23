# Porting map: mnas (C#) → mnas-go

The Go code is a port of logic that is already tested in `mnas`. Port behavior and test cases, not C# idioms.

| Go package | Comes from (repository root) | Notes |
|---|---|---|
| `internal/targets` | `src/Miautrix.NetworkScanner.Core/ScanTargets.cs`, tests in `tests/Miautrix.NetworkScanner.Core.Tests/CorePrimitivesTests.cs` | Add the address rules, `/22` cap, exclusions and `--targets-file` |
| `internal/probe` (arp) | `src/Miautrix.NetworkScanner.Engine/Discovery/ArpResolver.cs` | `SendARP` from `iphlpapi.dll` via `windows.NewLazySystemDLL`; one call per address, off the caller goroutine |
| `internal/probe` (icmp, tcp) | `src/Miautrix.NetworkScanner.Engine/Scanning/LivenessProbes.cs` | ICMP through `IcmpSendEcho` on Windows; TCP refusal = alive, timeout = no evidence |
| `internal/probe` (dns) | `src/Miautrix.NetworkScanner.Engine/Discovery/DnsProbe.cs` | Reverse lookup with timeout |
| `internal/pipeline` | `src/Miautrix.NetworkScanner.Engine/Scanning/ScanPipeline.cs` | Goroutines + semaphore + `golang.org/x/time/rate`; per-host errors never stop the scan |
| `internal/classify` (oui) | `src/Miautrix.NetworkScanner.Engine/Discovery/OuiDatabase.cs`, fixture `tests/Miautrix.NetworkScanner.Engine.Tests/Fixtures/oui-sample.csv` | No download: `--oui-file` only |
| `internal/classify` (type) | `src/Miautrix.NetworkScanner.Core/Fingerprinting.cs` | Same rules and `DeviceType` names |
| `internal/classify` (identity) | `src/Miautrix.NetworkScanner.Core/AssetIdentity.cs` | Within one scan only: key by MAC, otherwise by IP |
| `internal/netif`, `internal/neighbors` | new | `GetIpNetTable2`, `GetBestInterfaceEx` on Windows; `/proc/net/arp` and `net.Interfaces` on Linux |
| `internal/output` | new | `docs/output-format.md` |
| `internal/bench`, `internal/winsvc` | new | `docs/cli.md` |
