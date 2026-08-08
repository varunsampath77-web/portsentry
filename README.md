HEAD
# PortSentry

A Windows-based network intrusion detection tool that catches port-scanning
and reconnaissance activity in real time, using two independent detection
methods.

## How it works

**1. Trap Ports (Honeypot)**
Opens listener sockets on ports that should never receive legitimate
traffic (21, 23, 8081, 8888, 9999). Any connection attempt to these is
inherently suspicious, since nothing real ever runs there. This is the
same core technique the original PortSentry tool used.

**2. Rate-Based Scan Detection**
Continuously monitors live network connections (via `psutil`) and flags
any remote IP that touches an unusually high number of distinct ports in
a short time window -- the classic signature of a port scan.

Every detection event is written to a timestamped CSV log with the
source IP, port, and which method caught it.

## Tech stack

- Python 3
- `socket`, `threading` (built-in)
- `psutil` for live connection monitoring

## Setup

```bash
pip install psutil
python portsentry.py
```

Run as Administrator for reliable port binding.

## Testing it yourself

**Trap ports:**
```bash
python -c "import socket; s=socket.socket(); s.connect(('127.0.0.1', 8081))"
```

**Rate detector (requires nmap):**
```bash
nmap -p 1-100 127.0.0.1
```

## Example output

```
[*] PortSentry starting...
[*] Trap listening on port 8081
[ALERT] Connection attempt to trap port 8081 from 127.0.0.1
[ALERT] Possible port scan from 10.42.12.202: 6 ports in 10s
```

## Known limitation

The rate-based detector is intentionally sensitive and can flag bursty,
legitimate traffic (e.g. background sync apps, streaming services) as a
false positive. In a production system this would be addressed with
allow-listing of known services or more advanced heuristics. Trap-port
detection has no such false-positive risk, since nothing legitimate ever
connects to those ports.

## Status

Actively tested with both trap-port and rate-based detection confirmed
working on Windows 11. Companion project to the USB Threat Detector as
part of a broader endpoint + network security toolset.

 826a3c3ea01a89dc0d42718970658ab27bd34c8a
