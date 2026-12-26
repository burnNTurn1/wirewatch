# Wirewatch

![Wirewatch](docs/screenshot.png)

A local packet-level network traffic anomaly monitor for Omarchy with optional post-scan AI review through your local Ollama server (`127.0.0.1:11434`).

Wirewatch records rich behavioral telemetry on a chosen network interface (defaulting to a 2-hour window) with zero LLM overhead during capture: directional flows (bytes uploaded vs. downloaded), non-standard ports, rare/unique DNS domains, per-minute/5-minute timeline windows, ARP/ICMP summaries, and real-time deterministic heuristic hints. Once recording finishes — or whenever you press `A` — it feeds that complete structured telemetry digest into a local Ollama model (such as `qwen3.5:9b` or `qwen3.5:4b-gpu`, with a 32K context window) so the model can **independently discover subtle abnormalities** rules miss (slow exfiltration, rare DGA/dynamic-DNS domains, odd outbound ports, off-hours bursts) and promote them directly into the main Abnormalities list alongside triaging deterministic alerts.

**Privacy first:** Wirewatch enforces a loopback-only endpoint check (`127.0.0.1` / `localhost` / `::1`) and never sends network traffic or digests off your machine.

## What it detects & maps

- **Interactive Network Map (`M`):** Passively discovers LAN devices (gateway, workstations, phones, smart TVs, IoT sensors) and external endpoints using Ethernet MAC/OUI vendor lookup, IP TTL OS hints, mDNS service announcements, DHCP hostnames/vendor classes, DNS queries, and TLS ClientHello SNI — with zero active scanning.
- **Local AI Device Identification:** Feeds each LAN device's passive fingerprint bundle to your local Ollama model (`qwen3.5:9b`, `qwen3.5:4b-gpu`, etc.) to guess the device type, role, confidence, and data-collection risk.
- **Commercial Vendor Telemetry & Privacy Auditing:** Flags commercial telemetry, ad-tracking, smart-TV ACR, and silent phone-home endpoints (via both DNS and TLS SNI, even when DNS-over-HTTPS is used) and asks local Ollama to highlight irresponsible outgoing vendor data collection.
- **Network Intrusion Detection:** Port scans, SYN floods, ARP spoofing, traffic spikes, DNS tunneling/bursts, host sweeps, periodic beaconing, high-risk ports, reset storms, plus LLM-discovered slow uploads/probes.
- **Standard `.pcap` Recording (`S` / `O`):** Records raw captured frames via `libpcap` during live scans so you can save standard `.pcap` files for later review in Wirewatch or Wireshark.

## Keyboard shortcuts

| Key | Action |
| --- | --- |
| `Space` | Start or stop scan |
| `A` | Analyze recorded traffic with local Ollama (or cancel while running) |
| `Up` / `Down` | Select abnormality |
| `Tab` | Cycle between session overview, network map, and anomaly detail |
| `M` | Open interactive network map |
| `F` | Cycle severity filter (`All` / `High` / `Medium` / `Low`) |
| `D` | Dismiss selected abnormality |
| `Ctrl+Z` / `Ctrl+Shift+Z` | Undo / redo dismiss |
| `C` | Copy selected abnormality to clipboard |
| `O` | Open an existing `.pcap` capture file |
| `S` | Save recorded `.pcap` capture to disk |
| `E` | Export session digest & local AI review as JSON |
| `X` | Clear session |
| `R` | Refresh network interfaces and local Ollama models |
| `?` | Show or hide the shortcuts overlay |
| `Q` | Quit (asks for confirmation if a scan is active) |

## Permissions for live packet capture

Capturing packets on a network interface requires `CAP_NET_RAW`. Wirewatch launches its built-in capture worker unprivileged first; if permission is denied, it prompts once via `pkexec` so only the minimal capture helper runs elevated while the GUI remains unprivileged.

If you prefer passwordless captures without `pkexec`, grant `cap_net_raw` to the installed binary:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip ~/.local/bin/wirewatch
```

## Command-line interface

```bash
wirewatch [file.pcap]                                  # Open the desktop app (optionally loading a .pcap)
wirewatch analyze capture.pcap [--json]                # Analyze an offline .pcap with no display
wirewatch capture --interface eth0 --duration 7200     # Stream NDJSON packet summaries
```

## Build & test

```bash
bin/build
bin/test -V
cmake --install build --prefix ~/.local
```
