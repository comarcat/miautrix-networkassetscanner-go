# Draft reply for openrmm-project/openrmm#412 (not posted; the owner posts it)

---

Thanks @P1N-GU. Here are the Windows measurements you asked for. Everything was run on our own lab VLANs, which we are authorized to test, and the output is redacted: no addresses, host names or credentials.

To get the numbers, I wrote a small standalone Go CLI that has no OpenRMM code in it. It is AGPL-3.0 and public: [comarcat/miautrix-networkassetscanner-go `go-v0.1.0`](https://github.com/comarcat/miautrix-networkassetscanner-go/tree/go-v0.1.0). The full write-up is in [docs/wineval-results.md](https://github.com/comarcat/miautrix-networkassetscanner-go/blob/go-v0.1.0/docs/wineval-results.md). The probe host was Windows Server 2025 (build 26100) running Defender: platform 4.18.26110.10, engine 1.1.26110.10, signatures 1.467.136.0, real-time protection on. I tested one onlink /24 and two /24s routed through an inter-VLAN firewall.

**1. Virtual service account and restricted SID.** All three APIs work. The service ran as `NT SERVICE\<svc>` with `SERVICE_SID_TYPE_RESTRICTED` (the same as `sc.exe sidtype <svc> restricted`), and its SID could write only to its output folder. Under that account, `GetIpNetTable2` returned the neighbor table. A sweep of the onlink /24 using `SendARP`, `IcmpSendEcho` and TCP found 29 hosts, and a routed /24 sweep with `IcmpSendEcho` and TCP found 14. No Npcap, raw sockets or extra privileges were needed. The token reported `TokenIsElevated=true`, which is normal for any service, but it had no enabled Administrators group, and its integrity level was High.

**2. `SendARP` sweep of a /24.** I kept exactly N synchronous calls in flight and ran each level three times:

| Concurrency | Duration | Found (baseline 30 neighbors) |
|---|---|---|
| 16 | 55–60 s | 33 |
| 32 | 29–30 s | 33–34 |
| 64 | 16.7 s | 33 |
| 128 | 8.4 s | 33–34 |

Unused addresses dominate the time: `SendARP` blocks about 3.6 s on each one (p95 4.2 s per call). Up to 128 concurrent calls, the hosts found did not change beyond ±1, which is normal churn. The restricted service account gave the same numbers, 31 found at both 16 and 64. I haven't measured a /22 yet. Extrapolating, it should take about 55 s at 64 and about 28 s at 128.

**3. Defender at ≥ 100 probes/s.** I ran ICMP and TCP connect (ports 22, 80, 443) against 508 routed addresses at 100, 200 and 500 probes/s. The achieved rates were 100–510 probes/s, measured between the first and last send. Defender logged **0 events** in `Microsoft-Windows-Windows Defender/Operational` at every rate, and real-time protection stayed on. We don't run a third-party EDR in this lab, so I can't speak for other products.

**Firewall refusals for unused addresses.** Your concern makes sense, but our routed VLANs returned **0 TCP refusals** through the firewall. The tool still guards against it. For each routed range, it computes refusal-only addresses ÷ probed addresses. At or above 0.8, it flags the range and marks those hosts as suspect rather than as real devices.

**SNMP gear we have:** Ubiquiti, Fortinet and Dell. We can share specific models and MIB walks, redacted, once SNMP is in scope.

Happy to rerun anything with different parameters, for example a /22, other ports, or a longer run at 500/s.
