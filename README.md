# PortSentry

A Windows-based network intrusion detection tool that catches port-scanning and reconnaissance activity in real time, using two independent detection methods — now paired with an interactive web showcase and log inspector.

## About

**PortSentry** is a lightweight, transparent host-defense utility built for Windows 11. Instead of relying on heavy packet-capture drivers, it uses Python's built-in `socket` and `threading` modules alongside `psutil` to detect reconnaissance as it happens and record every alert to a timestamped CSV audit trail (`portsentry_log.csv`).

It serves as the network-layer companion to the **USB Threat Detector** as part of a broader endpoint + network security toolset.

## How It Works

### 1. Trap Ports (Honeypot)
Opens listener sockets on ports that should never receive legitimate traffic (`21`, `23`, `8081`, `8888`, `9999`). Any connection attempt to these ports is inherently suspicious, since nothing real runs there — the same core tripwire technique used by the original PortSentry tool.

### 2. Rate-Based Scan Detection
Continuously monitors live TCP connections via `psutil.net_connections(kind="tcp")` and flags any remote IP that touches `>= 5` distinct ports within a `10`-second sliding window — the classic signature of a port scan.

Every detection event is written to `portsentry_log.csv` with the timestamp, source IP, port(s), and detection method.

## Interactive Web Page

This repository includes a static, zero-dependency web interface (`index.html`, `styles.css`, `app.js`) featuring:

- **Live Dual-Engine Simulator:** Click armed trap ports (`21`, `23`, `8081`, `8888`, `9999`), run an `nmap` sweep simulation, or test custom IP/port probes with a real-time 10-second sliding-window tracker and downloadable CSV output.
- **CSV Log Inspector:** Preloaded with sample entries from `portsentry_log.csv`, with method filtering (`Trap Port` / `Rate Detection`), IP/port search, and local `.csv` file loading.
- **Architecture & Setup Reference:** Interactive breakdown of the Python detection engines and copy-ready setup/testing commands.

To preview locally:

```bash
python -m http.server 8000
```

Then open `http://localhost:8000` in your browser.

## Tech Stack

- **Backend Detector:** Python 3, `socket`, `threading`, `csv`, `psutil`
- **Web Interface:** Semantic HTML5, Vanilla CSS, Vanilla JavaScript

## Setup & Usage

```bash
pip install psutil
python portsentry.py
```

> Run as Administrator on Windows for reliable binding on lower trap ports (`21`, `23`).

## Testing It Yourself

**Trap ports:**
```bash
python -c "import socket; s=socket.socket(); s.connect(('127.0.0.1', 8081))"
```

**Rate detector (requires `nmap`):**
```bash
nmap -p 1-100 127.0.0.1
```

## Example Output

```text
[*] PortSentry starting...
[*] Trap listening on port 8081
[ALERT] Connection attempt to trap port 8081 from 127.0.0.1
[ALERT] Possible port scan from 10.42.12.202: 6 ports in 10s
```

## Known Limitation

The rate-based detector is intentionally sensitive and can flag bursty, legitimate traffic (e.g. background sync apps, streaming services) as a false positive. In a production system this would be addressed with allow-listing of known services or state-based heuristics. Trap-port detection has no false-positive risk, since nothing legitimate ever connects to those ports.

## Status

Actively tested with both trap-port and rate-based detection confirmed working on Windows 11.

## About the Author

**Varun Sampath** ([@varunsampath77-web](https://github.com/varunsampath77-web))

Developer focused on practical cybersecurity tooling, Windows endpoint defense, and network telemetry — building lightweight, auditable security utilities that are easy to inspect, test, and extend.
