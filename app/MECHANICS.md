# Mechanics — what the original does, and what this rebuild keeps

Source: `C:\Program Files\Unicorn Soft\Unicorn HTTPS\UnicornHTTPS-core.dll` (native Windows PE,
924,672 bytes, sha256 `49c7e63d…`). The .NET front ends (`UnicornHTTPS.exe`,
`unicorn-https-service.exe`) are packed and could not be read, so everything about the windows
and menus is **estimated**. The native engine was read with Ghidra (Deep mode).

## 1. How the original intercepts traffic — observed

The engine drives the WinDivert driver (`WinDivertRecv` / `WinDivertSendEx` /
`WinDivertHelperParsePacket` / `WinDivertHelperCalcChecksums`, seen in the call list of
`FUN_180007660` at `0x180007660`).

Three packet filters are installed, one per feature:

| Feature | Export (address) | WinDivert filter string | Evidence |
|---|---|---|---|
| HTTPS (SNI) | `StartHTTPSFiltering` `0x18000af30` | `tcp and outbound and !loopback and !impostor and tcp.DstPort == 443 and (tcp.PayloadLength > 6 and tcp.Payload[0] == 22 and tcp.Payload[1] == 3 and (tcp.Payload[2] == 0 or tcp.Payload[2] == 1 or tcp.Payload[2] == 2 or tcp.Payload[2] == 3) and tcp.Payload[5] == 1)` | `ev_6da5b8f7…`, `ev_45732453…` |
| HTTP (Host) | `StartHTTPFiltering` `0x18000b2d0` | `tcp and outbound and !loopback and !impostor and tcp.DstPort == 80 and tcp.PayloadLength != 0` | `ev_6da5b8f7…` |
| DNS | `StartDNSFiltering` `0x18000b660` (loop `0x180006d90`) | `udp and !loopback and (udp.DstPort==53 or udp.SrcPort==53)` | `ev_b5912071…` |

Reading the HTTPS filter in words: only **outbound** packets to **port 443** whose TCP payload is
longer than 6 bytes, starts with byte 22 (0x16 = TLS handshake record), next byte 3 (SSL/TLS major
version), next byte 0–3 (record version), and whose 6th payload byte is 1 (handshake type
ClientHello). So the engine only touches the **first packet of a TLS handshake** — the ClientHello —
and never the encrypted stream after it.

`StartHTTPSFiltering` takes one argument and builds the filter object from one of two tables
(`0x1800c5590`/`0x180003610`/`0x1800037b0` when the argument is not 1, `0x1800c56b8`/… when it is
1): two operating modes of the same feature (`ev_45732453…`).

### What the receive loop does — observed (`FUN_180007660`, `0x180007660`)

1. `WinDivertRecv` up to 0x400 bytes; if the TCP payload is shorter than 2 bytes, recompute
   checksums and reinject untouched.
2. `WinDivertHelperParsePacket` → reads the IPv4 addresses and TCP ports.
3. Walks the TLS payload for `FUN_180008180` (a per-flow table lookup that returns 1 when that
   flow is on the bypass list and its counters/limits allow it) and for the two "bypass list"
   lookups `FUN_180007ea0` / `FUN_180008360` — both hash the byte string (FNV-1a 64:
   offset `0xcbf29ce484222325`, prime `0x100000001b3` — observed in `0x180008180`) and keep
   per-flow state, counters and timestamps.
4. Rewrite paths:
   - **Address rewrite** — four 32-bit fields (source address, destination address, source port,
     destination port of the parsed packet) are overwritten from a stored 4-dword record
     (`param_1[0xaf]`), then checksums are recalculated and the packet reinjected. This is how a
     host name that the ISP answers with a blocked address is steered to the address the app
     obtained itself (the encrypted-DNS part). Evidence `ev_6d3b43fb…`.
   - **Send-and-callback path** — when `FUN_180008180` says the flow is handled, the packet is
     sent once, and then `FUN_180007280` (frees a stored object, a reference-counted release) and
     a virtual call `(*(param_1)+8)(param_1)` run. What exactly is sent after that is **unknown**
     — the split/second-packet routine was not located in this pass.
   - **Repeater bookkeeping** — `FUN_180007ca0` (`0x180007ca0`) keeps per-flow attempt records and
     advances an index as `(last + 1) % param_7`: a cyclic counter over `param_7` slots, plus a
     coarse timestamp `(QueryPerformanceCounter() >> 23)`. At a 10 MHz counter that is about
     0.84 s per tick (`QueryPerformanceCounter` frequency is a Windows convention — **derived**,
     the frequency is not in the binary).

### Constants observed in the engine

| Name | Value | Where |
|---|---|---|
| HTTPS filter (above) | string | `.rdata` `0x1800c55b0` |
| HTTP filter (above) | string | `.rdata` `0x1800c5730` |
| DNS filter (above) | string | `.rdata` `0x1800c5260` |
| FNV-1a 64 offset basis | `0xcbf29ce484222325` | `0x180008180`, `0x180007ea0` |
| FNV-1a 64 prime | `0x100000001b3` | same |
| HTTP verbs table | `GET `, `HEAD `, `POST `, `PUT `, `DELETE `, `CONNECT `, `OPTIONS ` | `0x1800c56e0` |
| Host header literal | `Host: ` | `0x1800c5798` |
| DNS filter config constant | `10` written to filter field `+0x80` in `StartDNSFiltering` | `ev_af78bf59…` (meaning unknown; 10 is also DNS type NULL) |
| DNS control event names | `START DNS CHANGE`, `START DNS FLUSH`, `STOP DNS CHANGE` | `ev_5adc6625…` |
| HTTPS control event names | `START HTTPS BYPASS`, `STOP HTTPS BYPASS` (seen in `StartHTTPSFiltering`) | `ev_45732453…` |
| WinDivert recv buffer | 0x400 bytes | `FUN_180007660` |

Exports (all 13): `GetDNSWinDivertOpenError`, `GetHTTPSWinDivertOpenError`,
`GetHTTPWinDivertOpenError`, `StartDNSFiltering`, `StartHTTPFiltering`, `StartHTTPSFiltering`,
`StopDNSFiltering`, `StopHTTPFiltering`, `StopHTTPSFiltering`, `SetBypassDNSAddr`,
`SetSystemDNSAddr`, `UpdateBypassFilteringList` (+1 unnamed) — `ev_c04aa7e9…`, `ev_dc201f68…`,
`ev_acb25611…`.

## 2. What this rebuild does instead — my design (marked estimated)

A desktop window process cannot load the WinDivert driver, and nothing here installs a kernel
driver. So the rebuild moves the same two ideas **into the browser's own connections**, which is
where a browser can do them honestly:

1. **SNI fragmentation (estimated split rule).** The browser builds its own TLS ClientHello
   (rustls). Instead of letting the OS send the ClientHello in one write, the bytes are written to
   the socket in several pieces with `TCP_NODELAY` on, so they leave as separate TCP segments:
   piece 1 ends **1 byte inside the SNI host name**, the rest follows in chunks of `chunk` bytes.
   A DPI box that only inspects the first segment sees a truncated host name. The original rotates
   its attempt index `(last+1) % count`; this rebuild uses a fixed, visible split point instead
   (**estimated** — the original's exact split offsets were not located).
   - Segment count and split offset are shown live in the app's log.
2. **Encrypted DNS (DoH).** Host names are resolved with a DNS-over-HTTPS POST
   (`application/dns-message`) to `https://1.1.1.1/dns-query`, verified against the WebPKI root
   list. If DoH fails or is switched off, the system resolver is used. The address the app
   obtained is the one it connects to — the same net effect as the engine's address rewrite step.
   (`SetBypassDNSAddr`/`SetSystemDNSAddr` show the original's UI supplied the addresses; the
   servers it used are in the packed front end and were **not readable**.)
3. **No proxy, no speed loss** — traffic goes from this PC straight to the destination address.

## 3. Not reproduced

- WinDivert packet capture/redirection and the two address/packet rewrite paths in
  `FUN_180007660`. This app only fragments and resolves for its own connections.
- The HTTP port-80 Host-header feature.
- The DNS throttle/redirect for *other* programs on the machine (port-53 UDP capture).
- The 0.84 s coarse timestamp and the `(last+1)%n` rotation.
