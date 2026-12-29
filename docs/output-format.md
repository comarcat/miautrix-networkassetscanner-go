# mnas-go output format (0.1.1)

Every command prints one document, in JSON (default) or XML (`--format xml`). Both carry the same data.

## Rules

- **JSON:** camelCase keys, 2-space indent, trailing newline. Empty strings, empty lists and unset optional numbers are omitted. Always written, even when zero or false: every boolean; every field of the `options` block; every count, ratio and duration of report, range and run records (`addresses`, `alive`, `refusalRatio`, `durationMs`, `found`, `timeouts`, `sent`, `answered`, `open`, `refused`, `events`, `baseline`, `missedBaseline`). `rttMs` is written whenever ICMP answered. A zero time is omitted.
- **XML:** UTF-8, no namespace. **Data goes in attributes, not in child elements.** Each record is one element, usually self-closing. Lists of simple values (methods, ports) are one attribute with comma-separated values. Child elements are used only for repeated records (`range`, `host`, `interface`, `neighbor`, `run`, `event`, `error`). Empty attributes are omitted.
- **Times:** UTC, RFC 3339 with milliseconds (`2026-12-23T02:54:18.123Z`). **Durations:** integer milliseconds in fields ending in `Ms`, except `rttMs`, `avgCallMs` and `p95CallMs`, which may have decimals.
- **MAC addresses:** lower case, colon separated (`00:15:5d:01:02:03`).
- **Device types:** `Unknown`, `WindowsWorkstation`, `WindowsServer`, `LinuxServer`, `Unix`, `VMwareHost`, `HyperVHost`, `Switch`, `Router`, `Firewall`, `WirelessAccessPoint`, `Printer`, `Nas`, `Ups`, `IpCamera`, `VoipPhone`, `IoT`, `VirtualMachine` (same names as `mnas`).
- **Liveness methods:** `arp`, `icmp`, `tcp`, `dns`.
- Every document except `version` carries `tool`, `version`, `command`, `startedAt`, `completedAt`, `durationMs` and a `host` block describing the machine that ran it. The `bench` documents also carry an `options` block (JSON) whose fields are root attributes in XML.

## Common blocks

**host** (the machine that ran the command)

| JSON | XML attribute on the root | Meaning |
|---|---|---|
| `host.os` | `os` | `windows` or `linux` |
| `host.osVersion` | `osVersion` | e.g. `10.0.26100` |
| `host.arch` | `arch` | `amd64`, `arm64` |
| `host.user` | `user` | Account name; `redacted` with `--redact` |
| `host.elevated` | `elevated` | Process token is elevated |
| `host.admin` | `admin` | The token has an enabled `BUILTIN\Administrators` group; on Linux, the effective user is root |
| `host.integrity` | `integrity` | Windows token integrity level: `low`, `medium`, `high` or `system`; omitted on Linux |
| `host.restrictedSid` | `restrictedSid` | Process token has a restricted SID (Windows service runs) |
| `host.service` | `service` | Running as a Windows service |

**error**

| JSON | XML | Meaning |
|---|---|---|
| `scope` | `scope` | `global`, `range` or `host` |
| `target` | `target` | Address or range it refers to (omitted for global) |
| `method` | `method` | Probe that failed, if any |
| `message` | `message` | Text |

## `scan`

JSON:

```json
{
  "tool": "mnas-go", "version": "0.1.1", "command": "scan",
  "startedAt": "2026-12-23T02:54:18.123Z", "completedAt": "2026-12-23T02:55:02.456Z", "durationMs": 44333,
  "host": { "os": "windows", "osVersion": "10.0.26100", "arch": "amd64", "user": "tech", "elevated": false, "admin": false, "integrity": "medium", "restrictedSid": false, "service": false },
  "options": { "methods": ["arp","icmp","tcp","dns"], "ports": [22,80,443], "rate": 100, "concurrency": 64, "timeoutMs": 1000, "tcpTimeoutMs": 2500, "retries": 1, "refusalThreshold": 0.8, "refusalMin": 8, "redacted": false },
  "excluded": ["10.0.10.1"],
  "ranges": [
    {
      "target": "10.0.10.0/24", "interface": "Ethernet 2", "interfaceIndex": 12, "reach": "onlink",
      "addresses": 254, "alive": 37, "suspect": 0, "refusalRatio": 0.0, "suspectRefusals": false, "durationMs": 21000,
      "hosts": [
        { "ip": "10.0.10.5", "alive": true, "methods": ["arp","icmp","tcp"], "mac": "00:15:5d:01:02:03", "macPrivate": false,
          "vendor": "Microsoft Corporation", "hostname": "srv01.lab.local", "type": "WindowsServer", "confidence": 80,
          "rttMs": 0.8, "openPorts": [135,445,3389], "refusedPorts": [22], "suspect": false }
      ],
      "errors": [ { "scope": "host", "target": "10.0.10.9", "method": "dns", "message": "lookup timed out" } ]
    }
  ],
  "errors": []
}
```

XML:

```xml
<scan tool="mnas-go" version="0.1.1" startedAt="2026-12-23T02:54:18.123Z" completedAt="2026-12-23T02:55:02.456Z" durationMs="44333"
      os="windows" osVersion="10.0.26100" arch="amd64" user="tech" elevated="false" admin="false" integrity="medium" restrictedSid="false" service="false"
      methods="arp,icmp,tcp,dns" ports="22,80,443" rate="100" concurrency="64" timeoutMs="1000" tcpTimeoutMs="2500" retries="1" refusalThreshold="0.8" refusalMin="8" redacted="false"
      excluded="10.0.10.1">
  <range target="10.0.10.0/24" interface="Ethernet 2" interfaceIndex="12" reach="onlink" addresses="254" alive="37" suspect="0" refusalRatio="0" suspectRefusals="false" durationMs="21000">
    <host ip="10.0.10.5" alive="true" methods="arp,icmp,tcp" mac="00:15:5d:01:02:03" macPrivate="false" vendor="Microsoft Corporation"
          hostname="srv01.lab.local" type="WindowsServer" confidence="80" rttMs="0.8" openPorts="135,445,3389" refusedPorts="22" suspect="false"/>
    <error scope="host" target="10.0.10.9" method="dns" message="lookup timed out"/>
  </range>
  <error scope="global" message="..."/>
</scan>
```

| Field | Meaning |
|---|---|
| `options.tcpTimeoutMs` | Effective TCP connect timeout, reported even when no TCP probe runs; `timeoutMs` continues to apply to ARP, ICMP and DNS |
| `range.reach` | `onlink` (host has an address in the range; ARP used) or `routed` |
| `range.addresses` | Addresses probed after exclusions |
| `range.alive` | Hosts that answered and are counted as real devices; suspect hosts are excluded |
| `range.suspect` | Answered hosts marked suspect on a range flagged by `suspectRefusals`; zero on unflagged ranges |
| `range.refusalRatio` | Fraction of refusal-only plus unanswered hosts whose only answer was a TCP refusal |
| `range.suspectRefusals` | On routed ranges, `refusalRatio` reached `--refusal-threshold` and at least `--refusal-min` hosts answered only with TCP refusals |
| `host.macPrivate` | The MAC has the locally administered bit set (randomized MAC) |
| `host.confidence` | 0–100, how sure the type classification is |
| `host.refusedPorts` | Ports that actively refused the connection |
| `host.suspect` | Alive only through TCP refusals on a range with `suspectRefusals` |

`host.alive` means the host answered a probe. It remains `true` for suspect hosts, including hosts that answered with a TCP reset. `range.alive` counts non-suspect hosts as real devices, and `range.suspect` counts the suspect hosts separately.

`refusalRatio` is refusal-only hosts divided by refusal-only plus unanswered hosts. Hosts that answered ping or have open ports are excluded from the denominator. A routed range is flagged only when the ratio reaches `refusalThreshold` and at least `refusalMin` refusal-only hosts were found; onlink ranges are never flagged.

Hosts are sorted by IP. Without `--all`, only alive hosts are listed.

## `interfaces`

```xml
<interfaces tool="mnas-go" version="0.1.1" ... os="windows" ...>
  <interface name="Ethernet 2" index="12" mac="00:15:5d:01:02:03" type="ethernet" up="true" ipv4="10.0.10.2/24,10.0.11.2/24" gateways="10.0.10.1" mtu="1500"/>
</interfaces>
```

JSON: `"interfaces": [{ "name", "index", "mac", "type", "up", "ipv4": ["10.0.10.2/24"], "ipv6": [...], "gateways": [...], "mtu" }]`.

## `neighbors`

```xml
<neighbors tool="mnas-go" version="0.1.1" ...>
  <neighbor ip="10.0.10.5" mac="00:15:5d:01:02:03" interface="Ethernet 2" interfaceIndex="12" state="reachable" vendor="Microsoft Corporation"/>
</neighbors>
```

JSON: `"neighbors": [{ "ip", "mac", "interface", "interfaceIndex", "state", "vendor" }]`. `state` is `reachable`, `stale`, `delay`, `probe`, `incomplete`, `permanent` or `unknown`.

## `bench arp`

```xml
<bench kind="arp" target="10.0.10.0/24" addresses="254" baseline="35" ... os="windows" ...>
  <run concurrency="8" repeat="1" durationMs="41000" found="37" missedBaseline="0" timeouts="217" avgCallMs="152.4" p95CallMs="3010.2"/>
  <run concurrency="16" repeat="1" durationMs="20500" found="37" missedBaseline="0" timeouts="217" avgCallMs="150.1" p95CallMs="3008.7"/>
</bench>
```

JSON: `"kind": "arp", "target", "addresses", "baseline", "options": { "concurrencyLevels": [8,16], "repeat": 1, "timeoutMs": 1000, "tcpTimeoutMs": 1000, "redacted": false }, "runs": [{ "concurrency", "repeat", "durationMs", "found", "missedBaseline", "timeouts", "avgCallMs", "p95CallMs" }]`. In XML the options are root attributes: `concurrencyLevels="8,16" repeat="1" timeoutMs="1000" tcpTimeoutMs="1000" redacted="false"`.

## `bench rate`

```xml
<bench kind="rate" targets="10.0.20.0/24" addresses="254" ... os="windows" defenderVersion="4.18.25010.11" engineVersion="1.1.25010.1" signatureVersion="1.423.12.0" realtime="true|false|unknown" ...>
  <run method="icmp" rate="100" sent="254" answered="12" durationMs="2600" actualRate="97.7" events="0"/>
  <run method="tcp" rate="500" ports="22,80,443" sent="762" open="9" refused="30" durationMs="1600" actualRate="476.2" events="1"/>
  <event run="2" time="2026-12-23T03:01:02.000Z" id="1116" level="warning" provider="Microsoft-Windows-Windows Defender" message="..."/>
</bench>
```

JSON: `"kind": "rate", "targets", "addresses", "options": { "methods": ["icmp","tcp"], "rates": [100,200,500], "ports": [22,80,443], "timeoutMs": 1000, "tcpTimeoutMs": 2500, "events": true, "redacted": false }, "security": { "defenderVersion", "engineVersion", "signatureVersion", "realtime" }, "runs": [{ "method", "rate", "ports", "sent", "answered", "open", "refused", "durationMs", "actualRate", "events" }], "events": [{ "run", "time", "id", "level", "provider", "message" }]`. `run` in an event is the 1-based index of the run it fell in. In XML the options are root attributes (`methods="icmp,tcp" rates="100,200,500" ports="22,80,443" timeoutMs="1000" tcpTimeoutMs="2500" events="true" redacted="false"`).

`durationMs` is the total wall-clock duration of a run, including probe waits. `actualRate` is the number of successfully sent probes divided by the elapsed time between the first and last send timestamps, rounded to one decimal place. ICMP runs omit the `ports` field.

## `version`

```xml
<version tool="mnas-go" version="0.1.1" os="windows" arch="amd64" go="go1.27.5"/>
```

`version` has no header fields, no `host` block and no `options`. JSON: `{ "tool": "mnas-go", "version": "0.1.1", "os": "windows", "arch": "amd64", "go": "go1.27.5" }`.

## Redaction (`--redact`)

| Value | Replaced by |
|---|---|
| IPv4 address | `r<range index>.h<host index>`, e.g. `r1.h5`. Ranges become `range1`, `range2`... |
| MAC | first three bytes kept, rest `xx` (`00:15:5d:xx:xx:xx`), so the vendor still shows |
| Host name | `host-<n>`, one counter across the whole document |
| Interface address / gateway (`interfaces`) | `if<index>.a<n>/<prefix length>` / `if<index>.gw<n>` |
| Interface name | `if<index>` (left empty when the original is empty) |
| User | `redacted` |
| Admin / integrity | Kept; these fields are not sensitive |
| Event `message` | omitted |
| Error `message` | kept, with every known IP and host name replaced by its placeholder |

Vendor, type, ports, counts and timings are kept.
Realtime is a string with values `true`, `false` or `unknown`; `unknown` means Windows did not expose a reliable registry state.
