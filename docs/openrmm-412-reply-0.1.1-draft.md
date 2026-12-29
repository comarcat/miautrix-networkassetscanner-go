# Draft reply for openrmm-project/openrmm#412, follow-up to comment 8133808308 (not posted; the owner posts it)

---

Thanks for reading the code. You were right on all three points, and they are fixed in [`go-v0.1.1`](https://github.com/comarcat/miautrix-networkassetscanner-go/releases/tag/go-v0.1.1). The updated write-up is in [docs/wineval-results.md](https://github.com/comarcat/miautrix-networkassetscanner-go/blob/go-v0.1.1/docs/wineval-results.md#011-follow-up-2026-12-28).

**1. The 1 s timeout was hiding the refusals.** I repeated `--methods tcp --rates 100 --ports 22,80,443` on the same two routed /24s:

| Timeout | Sent | Open | Refused | Defender events |
|---|---|---|---|---|
| 1 s | 1,524 | 29 | 0 | 0 |
| 3 s | 1,524 | 29 | 26 | 0 |

So the "0 refusals" in my earlier comment was wrong. A scan with ICMP and TCP at 3 s showed where the refusals come from. All 15 hosts with a refused port also answer ping (12 on one VLAN, 3 on the other), and no address gave only a refusal. So our inter-VLAN firewall does not refuse for unused addresses; these are real hosts closing ports.

0.1.1 adds a separate `--tcp-timeout`. On Windows it defaults to max(`--timeout`, 2.5 s), and the value used is reported as `tcpTimeoutMs`. With the new defaults (12 ports), the two ranges found 16 and 3 hosts, 0 suspect, in 257 s.

**2. Refusal guard ratio.** The ratio is now refusal-only ÷ (refusal-only + unanswered), so your 51/203 example gives 1.0. A range is flagged only with at least `--refusal-min` refusal-only hosts (default 8), so a single device that only refuses is not flagged. The tests cover your example and the boundary cases.

**3. Count.** Range `alive` now excludes suspect hosts, and a separate `suspect` count is reported. Suspect hosts are still listed with `suspect=true`.

**Firewall alerts:** none at 100, 200 or 500 probes/s. We have also run the same tool profile across VLANs with more than 1,000 devices at 100 concurrent requests, without firewall alerts.

**/22:** agreed, about 67 s at 64 and about 33 s at 128. I corrected the write-up.

**SNMP:** understood, no MIB walks. Models later, once the templates exist.

Happy to test the named pipe or the install, update and remove steps on our hosts when you get there.
