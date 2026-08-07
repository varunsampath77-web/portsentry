"""
PortSentry (Windows)
---------------------
Detects port-scanning / reconnaissance activity two ways:

1. TRAP PORTS: Opens listener sockets on ports that should never receive
   legitimate traffic. Any connection attempt to these is inherently
   suspicious (classic honeypot/tripwire technique -- this is how the
   original PortSentry tool worked).

2. RATE DETECTION: Uses psutil to watch active connections and flags any
   remote IP that touches an unusually high number of distinct ports in
   a short time window (the real signature of a port scan).

Install requirements first:
    pip install psutil

Run with:
    python portsentry.py
(Run as Administrator so binding to lower ports works reliably.)
"""

import socket
import threading
import csv
import os
import time
from datetime import datetime
from collections import defaultdict

try:
    import psutil
except ImportError:
    psutil = None

LOG_FILE = "portsentry_log.csv"

# Ports nobody legitimately connects to on your dev machine.
# Feel free to add/remove based on what's free on your system.
TRAP_PORTS = [21, 23, 8081, 8888, 9999]

# For rate-based detection: how many distinct ports from one IP within
# this many seconds counts as a scan.
SCAN_THRESHOLD_PORTS = 5
SCAN_WINDOW_SECONDS = 10


def log_event(source_ip: str, port, method: str):
    file_exists = os.path.isfile(LOG_FILE)
    with open(LOG_FILE, mode="a", newline="") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(["Timestamp", "Source IP", "Port", "Detection Method"])
        writer.writerow([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), source_ip, port, method])


def run_trap_port(port: int):
    """Opens a listener on a port that should never get real traffic."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(5)
        print(f"[*] Trap listening on port {port}")

        while True:
            conn, addr = s.accept()
            ip, src_port = addr
            print(f"[ALERT] Connection attempt to trap port {port} from {ip}")
            log_event(ip, port, "Trap Port")
            conn.close()
    except PermissionError:
        print(f"[!] Could not bind port {port} (try running as Administrator)")
    except OSError as e:
        print(f"[!] Port {port} unavailable: {e}")


def run_rate_detector():
    """Watches live connections and flags IPs hitting many ports fast."""
    if psutil is None:
        print("[!] psutil not installed -- skipping rate-based detection. "
              "Run: pip install psutil")
        return

    print("[*] Rate-based scan detector running...")
    activity = defaultdict(list)  # ip -> list of (port, timestamp)
    already_flagged = set()

    while True:
        try:
            conns = psutil.net_connections(kind="tcp")
            now = time.time()

            for c in conns:
                if c.raddr:
                    ip = c.raddr.ip
                    port = c.laddr.port
                    activity[ip].append((port, now))

            for ip, events in list(activity.items()):
                # keep only recent events within the scan window
                recent = [e for e in events if now - e[1] <= SCAN_WINDOW_SECONDS]
                activity[ip] = recent
                distinct_ports = {p for p, t in recent}

                if len(distinct_ports) >= SCAN_THRESHOLD_PORTS and ip not in already_flagged:
                    print(f"[ALERT] Possible port scan from {ip}: "
                          f"{len(distinct_ports)} ports in {SCAN_WINDOW_SECONDS}s")
                    log_event(ip, ",".join(map(str, distinct_ports)), "Rate Detection")
                    already_flagged.add(ip)

            time.sleep(2)
        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"[!] Rate detector error: {e}")
            time.sleep(2)


def main():
    print("[*] PortSentry starting...")
    print(f"[*] Logging to {LOG_FILE}\n")

    threads = []
    for port in TRAP_PORTS:
        t = threading.Thread(target=run_trap_port, args=(port,), daemon=True)
        t.start()
        threads.append(t)

    rate_thread = threading.Thread(target=run_rate_detector, daemon=True)
    rate_thread.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Stopping PortSentry.")


if __name__ == "__main__":
    main()