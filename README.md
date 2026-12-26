# Wirewatch

![Wirewatch](docs/screenshot.png)

A local packet-level network traffic anomaly monitor for Omarchy with optional post-scan AI review through your local Ollama server (`127.0.0.1:11434`).

Wirewatch records rich behavioral telemetry on a chosen network interface (defaulting to a 2-hour window) with zero LLM overhead during capture: directional flows (bytes uploaded vs. downloaded), non-standard ports, rare/unique DNS domains, per-minute/5-minute timeline windows, ARP/ICMP summaries, and real-time deterministic heuristic hints. Once recording finishes — or whenever you press `A` — it feeds that complete structured telemetry digest into a local Ollama model (such as `qwen3.5:9b` or `qwen3.5:4b-gpu`, with a 32K context window) so the model can **independently discover subtle abnormalities** rules miss (slow exfiltration, rare DGA/dynamic-DNS domains, odd outbound ports, off-hours bursts) and promote them directly into the main Abnormalities list alongside triaging deterministic alerts.

**Privacy first:** Wirewatch enforces a loopback-only endpoint check (`127.0.0.1` / `localhost` / `::1`) and never sends network traffic or digests off your machine.

## What it detects

- **Port scans** — one host probing many distinct destination ports in 60s
- **SYN floods** — TCP SYN bursts with low ACK balance
- **ARP spoofing** — MAC address changes for an observed IP on the LAN
- **Traffic spikes** — sudden byte or packet rate surges above a rolling baseline
- **DNS anomalies** — high-entropy / overly long query names (tunneling) and query bursts
- **Host sweeps** — one source sweeping many hosts on a port or via ICMP echo
- **Periodic beaconing** — regular low-jitter callback intervals to an external endpoint
- **High-risk ports** — traffic on commonly abused or sensitive ports (Telnet, SMB, RDP, VNC, 4444, etc.)
- **Connection reset storms** — bursts of TCP RST or ICMP Unreachable errors

## Keyboard shortcuts

| Key | Action |
| --- | --- |
| `Space` | Start or stop scan |
| `A` | Analyze recorded traffic with local Ollama (or cancel while running) |
| `Up` / `Down` | Select abnormality |
| `Tab` | Switch between session overview and selected anomaly detail |
| `F` | Cycle severity filter (`All` / `High` / `Medium` / `Low`) |
| `D` | Dismiss selected abnormality |
| `Ctrl+Z` / `Ctrl+Shift+Z` | Undo / redo dismiss |
| `C` | Copy selected abnormality to clipboard |
| `O` | Open an existing `.pcap` capture file |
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
