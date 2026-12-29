# mnas-go 0.1.x: Windows evaluation results (OpenRMM RFC #412)

These are answers, with measurements, to the three questions the maintainer asked in
openrmm-project/openrmm#412 (comment 7975343977). Every run was on a lab network that
the owner authorized. Addresses, host names, user names and MAC suffixes are redacted
(`--redact`). The ranges are called VLAN A, B and C.

## Test environment

| Item | Value |
|---|---|
| Probe host | Windows Server 2025 Datacenter, build 10.0.26100, amd64, Hyper-V vSwitch NIC |
| Tool | mnas-go 0.1.0 (Go 1.27.5, `CGO_ENABLED=0`) |
| Security | Microsoft Defender Antivirus: platform 4.18.26110.10, engine 1.1.26110.10, signatures 1.467.136.0, real-time protection on. No third-party EDR. |
| VLAN A | /24, onlink (the probe host has an address in it) |
| VLAN B, VLAN C | /24 each, routed through the default gateway (an inter-VLAN router/firewall) |
| Date | 2026-12-23 |

Sweeps use the Windows APIs `SendARP`, `IcmpSendEcho` and `GetIpNetTable2` from `iphlpapi.dll`,
plus plain TCP connect. ARP is used only on onlink ranges. On routed ranges, a TCP refusal counts as
alive, and a timeout counts as no evidence.

## Q1: Do the APIs work as a virtual service account with a restricted service SID?

**Yes.** `mnas-go service install` creates a demand-start service with the following setup:
- It runs as `NT SERVICE\mnas-go-eval` and has `SERVICE_SID_TYPE_RESTRICTED`, the same as `sc.exe sidtype <svc> restricted`.
- Its service SID can write only to the output folder.
- It runs one command and records the process token in the result.

| Command run as the service | Result | Token recorded in the result |
|---|---|---|
| `neighbors` (`GetIpNetTable2`) | 290 entries, 21 ms, exit 0 | restrictedSid=true, service=true, admin=false, integrity=high |
| `scan` VLAN A, onlink (`SendARP` + `IcmpSendEcho` + TCP + DNS) | 29 alive of 254 (ARP 29, ICMP 27, TCP 24, DNS 6), 69.4 s, exit 0 | same |
| `scan` VLAN B, routed (`IcmpSendEcho` + TCP) | 14 alive of 254 (ICMP 14, TCP 14), refusal ratio 0, 56.6 s, exit 0 | same |
| `bench arp` VLAN A, concurrency 16 and 64 | 31 found at both levels (see Q2), exit 0 | same |

Notes:
- **`elevated` field:** Windows reports a service token as elevated (`TokenIsElevated`=true) because services do not get a UAC-filtered token. The useful facts are `admin=false` (no enabled BUILTIN\Administrators group) and `integrity=high`. mnas-go records all three.
- **No Npcap, no raw sockets, no extra privileges.** The three `iphlpapi` calls needed nothing beyond the restricted virtual account.

## Q2: How long does a `SendARP` sweep of a /24 take, and what concurrency is reliable?

`mnas-go bench arp <VLAN A> --concurrency 16,32,64,128 --repeat 3`, run interactively. Before each
run, the neighbor table (`GetIpNetTable2`) is read as a baseline. Exactly N synchronous `SendARP`
calls are in flight at any moment.

| Concurrency | Duration (3 runs) | Found | Missed baseline neighbors | p95 call |
|---|---|---|---|---|
| 16 | 55.5 / 59.6 / 58.6 s | 33 / 33 / 33 | 0 / 0 / 0 | 4.19 s |
| 32 | 30.3 / 29.3 / 29.4 s | 33 / 34 / 34 | 0 / 0 / 0 | 4.18–4.19 s |
| 64 | 16.7 / 16.7 / 16.7 s | 33 / 33 / 33 | 1 / 0 / 0 | 4.18–4.19 s |
| 128 | 8.4 / 8.4 / 8.3 s | 33 / 34 / 34 | 0 / 0 / 0 | 4.17–4.19 s |

The baseline had 30 neighbors.

Observations:
- **Unused addresses dominate the sweep time.** `SendARP` blocks for about 3–4 s on an unused address, which is Windows' own ARP retry timing. Duration is roughly (unused addresses × ~3.6 s) / concurrency.
- **Concurrency did not change the result on this network.** Up to 128 found the same hosts, within ±1, which is normal churn. The one baseline miss at 64 did not repeat.
- **Under the restricted service account,** concurrency 16 found 31 hosts in 56.7 s and 64 found 31 in 16.5 s. That matches the interactive runs.
- **We have not measured a /22.** Multiplying the /24 times by four gives about 67 s for a nearly empty /22 at concurrency 64, and about 33 s at 128. (0.1.0 of this document said 55 s and 28 s; corrected after the maintainer's review.)

Suggested default: concurrency 64 for a /24. Raise it toward 128 for a /22. Report
`found` against the neighbor-table baseline so that a lossy run is visible.

## Q3: How do Defender and EDR react to ICMP and TCP connect at ≥ 100 probes/s?

`mnas-go bench rate <VLAN B> <VLAN C> --rates 100,200,500 --ports 22,80,443 --events`, run interactively.
- The run covers 508 addresses: two routed /24s.
- For TCP, each (address, port) pair is one probe.
- `actualRate` is measured between the first and the last send.
- Defender events come from `Microsoft-Windows-Windows Defender/Operational` for each run window.

| Method | Target rate | Achieved | Sent | Response | Defender events |
|---|---|---|---|---|---|
| ICMP | 100 / 200 / 500 | 100.3 / 201.6 / 509.9 | 508 each | 17 echo replies | 0 / 0 / 0 |
| TCP connect | 100 / 200 / 500 | 100.1 / 200.5 / 503.2 | 1,524 each | 27 open, 0 refused | 0 / 0 / 0 |

Observations:
- **Defender raised no event at any rate up to 500 probes/s.** It raised no detection, no network-protection block and no configuration change, and real-time protection stayed on.
- **We have no third-party EDR in this lab.** Results from other products would have to come from someone else.
- **In the TCP rows, `answered` stays 0 because it counts only ICMP replies.** TCP results are in `open` and `refused`. This will be clarified in 0.1.1.

## The maintainer's concern: firewalls that refuse on behalf of unused addresses

> **Corrected in 0.1.1.** The "0 refusals" below was caused by the 1 s probe timeout, which is shorter than Windows' retry
> after a refused connect. See [0.1.1 follow-up](#011-follow-up-2026-12-28).

In 0.1.0, on both routed VLANs, through the lab's inter-VLAN firewall, we observed **0 refusals** with the 1 s timeout. `refusalRatio`
was 0, `suspectRefusals` was false, and no host was marked suspect. The 0.1.0 guard computed refusal-only addresses ÷ probed
addresses; 0.1.1 changes this (see below).

## Multi-VLAN scan

`mnas-go scan <VLAN A> <VLAN B> <VLAN C>` (default methods arp, icmp, tcp, dns; 12 ports; 100 probes/s shared) took 179.7 s:

| Range | Reach | Alive | Evidence | Suspect |
|---|---|---|---|---|
| VLAN A | onlink | 32 | ARP 30, ICMP 30, TCP 26, DNS 4 | 0 |
| VLAN B | routed | 14 | ICMP 14, TCP 14 | 0 |
| VLAN C | routed | 3 | ICMP 3, TCP 1 | 0 |

## Linux

The same binary is cross-compiled with `GOOS=linux`. It was tested in WSL2 Debian 13 (kernel 6.18), running as a normal user with no capabilities:
- **Test suite:** every package's test binary passes on Linux.
- **Two Linux-only bugs found and fixed:**
  - Unprivileged ICMP "ping sockets" rewrite the echo identifier, so replies are now matched on the sequence number and a random payload.
  - The `/proc/net/route` `Iface` column is an interface name, not an index.
- **Routed scan:** `scan <VLAN B> <VLAN C> --methods icmp,tcp --ports 22,80,443` gave 14 and 3 alive, which matches Windows. Refusal ratio was 0, and the scan took 40.7 s behind WSL NAT.
- **ICMP without root:** it uses `net.ipv4.ping_group_range`. If the user's group is outside that range, ICMP reports "not supported" and TCP still works.
- **No ARP sweep on Linux in 0.1.0:** the neighbor table is read from `/proc/net/arp`.

## Reproduce

```powershell
mnas-go bench arp <onlink /24> --concurrency 16,32,64,128 --repeat 3 --cooldown 2s --format json --redact
mnas-go bench rate <routed /24> <routed /24> --rates 100,200,500 --ports 22,80,443 --cooldown 5s --format json --redact
# elevated, once per command:
mnas-go service install --name mnas-go-eval --args "scan <range> --format json --redact"
mnas-go service start --name mnas-go-eval
mnas-go service uninstall --name mnas-go-eval
```

## 0.1.1 follow-up (2026-12-28)

The maintainer reviewed the code and the numbers ([#412 comment 8133808308](https://github.com/openrmm-project/openrmm/issues/412#issuecomment-8133808308)) and raised three points. All three were correct and are fixed in 0.1.1.

### The 1 s timeout hid the TCP refusals

On Windows, a refused connect is not reported right away: the stack retries the SYN for about 2 s first. Go turns those retries off only for loopback, so the loopback tests did not show it. The 0.1.0 default timeout was 1 s, so a refusal was counted as no answer.

`bench rate <VLAN B> <VLAN C> --methods tcp --rates 100 --ports 22,80,443` with the 0.1.0 binary, run on the same two routed VLANs:

| Timeout | Sent | Open | Refused | Duration | Defender events |
|---|---|---|---|---|---|
| 1 s | 1,524 | 29 | **0** | 16.2 s | 0 |
| 3 s | 1,524 | 29 | **26** | 18.2 s | 0 |

A follow-up `scan --methods icmp,tcp --ports 22,80,443 --timeout 3000ms` showed that **every refusal came from a host that also answers ICMP**:

| Range | Alive | Hosts with a refused port | Refusal-only addresses |
|---|---|---|---|
| VLAN B | 16 | 12 | 0 |
| VLAN C | 3 | 3 | 0 |

So on our routed VLANs the firewall does **not** send refusals on behalf of unused addresses. The refusals are real hosts closing ports.

**Fix in 0.1.1:** a separate `--tcp-timeout` on `scan` and `bench rate`. By default it is max(`--timeout`, 2.5 s) on Windows and `--timeout` elsewhere. The value used is reported as `tcpTimeoutMs`. The cost: TCP ports are probed one after another per host, so a silent address costs about ports × 2.5 s on Windows.

### The refusal guard

- **Ratio:** 0.1.1 computes refusal-only ÷ (refusal-only + unanswered), so hosts that answer ping or have open ports no longer dilute it. In the maintainer's example (51 ping hosts, 203 firewall refusals), the ratio is now 1.0 instead of 0.799.
- **Minimum sample:** a range is flagged only with at least `--refusal-min` refusal-only hosts (default 8), so a single real device that only refuses is not flagged.
- **Counts:** range `alive` now counts only non-suspect hosts, and a new per-range `suspect` count lists the rest. Suspect hosts are still listed, with `suspect=true`.

### Re-run with 0.1.1 defaults

`scan <VLAN B> <VLAN C>` (default methods, 12 ports, `tcpTimeoutMs` 2500, `refusalMin` 8), Windows Server 2025, interactive:

| Range | Reach | Alive | Suspect | Hosts with a refused port | Refusal-only | Refusal ratio |
|---|---|---|---|---|---|---|
| VLAN B | routed | 16 | 0 | 13 | 0 | 0 |
| VLAN C | routed | 3 | 0 | 3 | 0 | 0 |

Both ranges ran in parallel in 256.6 s (0.1.0 at 1 s: about 57 s per range). VLAN B found 16 hosts instead of 14 because the longer timeout catches slow hosts.

### Firewall alerts

The inter-VLAN firewall raised no scan or DoS alert for any of these runs, at 100, 200 or 500 probes/s. The owner has run the same tool profile across VLANs with more than 1,000 devices at 100 concurrent requests without firewall alerts.

## Known gaps after 0.1.1

- `answered` for TCP runs in `bench rate`;
- a /22 measurement;
- other EDR products;
- SNMP, which is not part of 0.1.x.
