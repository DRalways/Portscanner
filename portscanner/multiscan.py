#!/usr/bin/env python3
"""
multiscan.py — Multithreaded port scanner with optional banner grabbing.
Usage examples:
  python multiscan.py example.com --ports 1-1024 --threads 200 --timeout 1.0 --output report.json
  python multiscan.py 192.168.1.10 --ports 22,80,443 --banners
"""

import socket
import argparse
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

def parse_ports(ports_str):
    """Parse ports string:
       - single: 80
       - comma list: 22,80,443
       - range: 1-1024
       - combination: 22,80,100-200
    Returns a sorted unique list of ints.
    """
    result = set()
    for part in ports_str.split(','):
        part = part.strip()
        if '-' in part:
            a, b = part.split('-', 1)
            a, b = int(a), int(b)
            if a > b:
                a, b = b, a
            result.update(range(a, b+1))
        else:
            if part:
                result.add(int(part))
    return sorted(p for p in result if 1 <= p <= 65535)

def banner_grab(sock, timeout=1.0, recv_bytes=1024):
    """Attempt to read a banner (non-blocking)."""
    try:
        sock.settimeout(timeout)
        data = sock.recv(recv_bytes)
        if data:
            try:
                return data.decode('utf-8', errors='replace').strip()
            except Exception:
                return repr(data)
    except socket.timeout:
        return None
    except Exception:
        return None
    return None

def scan_port(host, port, timeout=1.0, do_banner=False):
    """Scan a single TCP port. Returns dict with result."""
    res = {
        "port": port,
        "status": "closed",
        "service": None,
        "banner": None,
        "error": None
    }
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            code = s.connect_ex((host, port))
            if code == 0:
                res["status"] = "open"
                # try simple service hint using getservbyport (not guaranteed)
                try:
                    res["service"] = socket.getservbyport(port)
                except Exception:
                    res["service"] = None

                if do_banner:
                    # try banner grab (best-effort)
                    try:
                        # For some protocols, sending small data helps (optional)
                        # But we avoid sending unless user wants aggressive checks.
                        b = banner_grab(s, timeout=timeout)
                        res["banner"] = b
                    except Exception as e:
                        res["banner"] = None
            else:
                res["status"] = "closed"
    except Exception as e:
        res["error"] = str(e)
    return res

def run_scan(host, ports, threads=100, timeout=1.0, do_banner=False):
    results = []
    # try resolve hostname to IP first for feedback
    try:
        ip = socket.gethostbyname(host)
    except Exception:
        ip = host  # keep whatever user gave; scan functions will fail accordingly

    start = datetime.utcnow().isoformat() + "Z"
    total = len(ports)
    with ThreadPoolExecutor(max_workers=threads) as exe:
        future_to_port = {exe.submit(scan_port, host, p, timeout, do_banner): p for p in ports}
        for i, fut in enumerate(as_completed(future_to_port), 1):
            p = future_to_port[fut]
            try:
                r = fut.result()
            except Exception as e:
                r = {"port": p, "status": "error", "error": str(e)}
            results.append(r)
            # simple progress output
            if i % 20 == 0 or i == total:
                open_count = sum(1 for x in results if x.get("status") == "open")
                print(f"[{i}/{total}] scanned, open: {open_count}", end="\r")
    print()  # newline after progress
    end = datetime.utcnow().isoformat() + "Z"
    return {
        "target": host,
        "ip": ip,
        "start": start,
        "end": end,
        "timeout": timeout,
        "threads": threads,
        "ports_scanned": total,
        "results": sorted(results, key=lambda x: x.get("port", 0))
    }

def save_report(report, path):
    with open(path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"Report saved to {path}")

def main():
    parser = argparse.ArgumentParser(description="Multithreaded TCP port scanner (Python).")
    parser.add_argument("host", help="Target host (domain or IP)")
    parser.add_argument("--ports", "-p", default="1-1024",
                        help="Ports to scan (default 1-1024). Format: 22,80,100-200")
    parser.add_argument("--threads", "-t", type=int, default=200, help="Max threads (default 200)")
    parser.add_argument("--timeout", type=float, default=0.8, help="Socket timeout in seconds (default 0.8s)")
    parser.add_argument("--banners", action="store_true", help="Attempt banner grabbing on open ports")
    parser.add_argument("--output", "-o", default="report.json", help="Output JSON report file")
    args = parser.parse_args()

    ports = parse_ports(args.ports)
    if not ports:
        print("No valid ports parsed. Exiting.")
        return

    print(f"Scanning {args.host} ({len(ports)} ports) with {args.threads} threads, timeout={args.timeout}s")
    report = run_scan(args.host, ports, threads=args.threads, timeout=args.timeout, do_banner=args.banners)
    save_report(report, args.output)

if __name__ == "__main__":
    main()

