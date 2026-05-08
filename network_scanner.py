#!/usr/bin/env python3
"""
network_scanner.py — Python Network Scanner
A command-line reconnaissance tool for IP scanning, host discovery,
and port scanning. Educational use / authorized networks only.
"""

import argparse
import concurrent.futures
import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import time
from datetime import datetime
from typing import Optional

# ─────────────────────────── ANSI Colors ────────────────────────────────────

class C:
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

def ok(msg):    print(f"  {C.GREEN}[+]{C.RESET} {msg}")
def warn(msg):  print(f"  {C.YELLOW}[!]{C.RESET} {msg}")
def err(msg):   print(f"  {C.RED}[-]{C.RESET} {msg}")
def info(msg):  print(f"  {C.CYAN}[*]{C.RESET} {msg}")

# ─────────────────────────── Banner ─────────────────────────────────────────

BANNER = f"""
{C.CYAN}{C.BOLD}
  ███╗   ██╗███████╗████████╗███████╗ ██████╗ █████╗ ███╗   ██╗
  ████╗  ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔══██╗████╗  ██║
  ██╔██╗ ██║█████╗     ██║   ███████╗██║     ███████║██╔██╗ ██║
  ██║╚██╗██║██╔══╝     ██║   ╚════██║██║     ██╔══██║██║╚██╗██║
  ██║ ╚████║███████╗   ██║   ███████║╚██████╗██║  ██║██║ ╚████║
  ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
{C.RESET}{C.DIM}  Python Network Scanner  |  Educational Use Only
  Use only on networks you own or have explicit permission to scan.
{C.RESET}"""

# ─────────────────────────── Common Services ────────────────────────────────

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 110: "POP3",
    119: "NNTP", 123: "NTP", 135: "RPC", 137: "NetBIOS", 138: "NetBIOS",
    139: "NetBIOS", 143: "IMAP", 161: "SNMP", 194: "IRC", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog", 515: "LPD",
    587: "SMTP(submission)", 631: "IPP", 636: "LDAPS", 993: "IMAPS",
    995: "POP3S", 1080: "SOCKS", 1433: "MSSQL", 1521: "Oracle",
    1723: "PPTP", 2049: "NFS", 2181: "ZooKeeper", 3306: "MySQL",
    3389: "RDP", 4444: "Metasploit", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 6443: "K8s API", 7001: "WebLogic", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "Jupyter", 9000: "PHP-FPM", 9200: "Elasticsearch",
    27017: "MongoDB",
}

PORT_PRESETS = {
    "top20": [21,22,23,25,53,80,110,135,139,143,443,445,
              993,995,1723,3306,3389,5900,8080,8443],
    "top100": sorted(COMMON_SERVICES.keys()),
    "web":    [80, 443, 8080, 8443, 8888, 3000, 5000],
    "db":     [1433, 1521, 3306, 5432, 6379, 9200, 27017],
    "all":    list(range(1, 65536)),
}

# ─────────────────────────── Ping / Host Discovery ──────────────────────────

def ping_host(ip: str, timeout: float = 1.0) -> bool:
    """Ping a single host using the OS ping command."""
    param = "-n" if sys.platform.startswith("win") else "-c"
    cmd = ["ping", param, "1", "-W", str(int(timeout * 1000))
           if sys.platform.startswith("win") else str(int(timeout)), ip]
    try:
        result = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=timeout + 1)
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False

def get_hostname(ip: str) -> str:
    """Reverse-resolve a hostname for the given IP."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return ""

def get_mac(ip: str) -> str:
    """Read ARP cache for MAC address (Linux only)."""
    try:
        with open("/proc/net/arp") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if parts[0] == ip:
                    return parts[3]
    except Exception:
        pass
    return ""

# ─────────────────────────── Port Scanning ──────────────────────────────────

def scan_port(ip: str, port: int, timeout: float = 0.5) -> dict:
    """Attempt a TCP connect to ip:port. Returns state and banner if open."""
    result = {"port": port, "state": "closed", "service": COMMON_SERVICES.get(port, ""), "banner": ""}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                result["state"] = "open"
                # Grab banner (best-effort)
                try:
                    s.settimeout(0.3)
                    banner = s.recv(256).decode(errors="replace").strip()
                    result["banner"] = banner.split("\n")[0][:80]
                except Exception:
                    pass
    except Exception:
        pass
    return result

def scan_ports(ip: str, ports: list[int], threads: int = 100,
               timeout: float = 0.5, show_closed: bool = False) -> list[dict]:
    """Scan a list of ports on the given IP using a thread pool."""
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(scan_port, ip, p, timeout): p for p in ports}
        for f in concurrent.futures.as_completed(futures):
            r = f.result()
            if r["state"] == "open" or show_closed:
                open_ports.append(r)
    return sorted(open_ports, key=lambda x: x["port"])

# ─────────────────────────── Network Sweep ──────────────────────────────────

def sweep_network(cidr: str, threads: int = 50, timeout: float = 1.0) -> list[dict]:
    """Ping-sweep an entire CIDR range and collect live hosts."""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        err(f"Invalid CIDR: {e}")
        return []

    hosts = [str(h) for h in network.hosts()]
    total  = len(hosts)
    live   = []
    done   = 0

    info(f"Sweeping {cidr}  ({total} hosts, {threads} threads) …\n")

    def probe(ip):
        up = ping_host(ip, timeout)
        return {"ip": ip, "alive": up}

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(probe, ip): ip for ip in hosts}
        for f in concurrent.futures.as_completed(futures):
            done += 1
            r = f.result()
            pct = done * 100 // total
            bar = ("█" * (pct // 5)).ljust(20)
            print(f"\r  {C.CYAN}[{bar}]{C.RESET} {pct:3d}%  {done}/{total}", end="", flush=True)
            if r["alive"]:
                live.append(r["ip"])

    print()  # newline after progress bar
    return live

# ─────────────────────────── OS Fingerprint (TTL) ───────────────────────────

def guess_os_by_ttl(ip: str) -> str:
    """Very rough OS guess from ICMP TTL value."""
    try:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=3).stdout
        for line in out.splitlines():
            if "ttl=" in line.lower():
                ttl = int(line.lower().split("ttl=")[1].split()[0])
                if ttl <= 64:
                    return f"Linux/Unix  (TTL={ttl})"
                elif ttl <= 128:
                    return f"Windows     (TTL={ttl})"
                else:
                    return f"Network dev (TTL={ttl})"
    except Exception:
        pass
    return "Unknown"

# ─────────────────────────── Report ─────────────────────────────────────────

def print_host_report(ip: str, ports: list[dict], hostname: str,
                      mac: str, os_guess: str):
    print(f"\n  {'─'*58}")
    print(f"  {C.BOLD}{C.CYAN}Host:{C.RESET}  {ip}", end="")
    if hostname:
        print(f"  ({hostname})", end="")
    print()
    if mac:
        print(f"  {C.DIM}MAC :{C.RESET}   {mac}")
    print(f"  {C.DIM}OS  :{C.RESET}   {os_guess}")
    print(f"  {'─'*58}")

    if not ports:
        warn("No open ports found.")
        return

    print(f"  {C.BOLD}{'PORT':<8} {'STATE':<8} {'SERVICE':<20} {'BANNER'}{C.RESET}")
    for p in ports:
        if p["state"] == "open":
            color = C.GREEN
            state_str = f"{color}open{C.RESET}"
        else:
            color = C.DIM
            state_str = f"{color}closed{C.RESET}"
        banner = p["banner"][:45] + "…" if len(p["banner"]) > 45 else p["banner"]
        print(f"  {color}{p['port']:<8}{C.RESET} {state_str:<17} {p['service']:<20} {C.DIM}{banner}{C.RESET}")

def save_json(data: dict, path: str):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)
    ok(f"Report saved → {path}")

# ─────────────────────────── CLI ────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="network_scanner",
        description="Python Network Scanner — IP/port reconnaissance tool",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Examples:
  Ping-sweep a /24:
      python3 network_scanner.py sweep 192.168.1.0/24

  Scan top-20 ports on one host:
      python3 network_scanner.py scan 192.168.1.1

  Scan specific ports with banner grabbing:
      python3 network_scanner.py scan 192.168.1.1 --ports 22,80,443,8080

  Scan top-100 ports and export JSON:
      python3 network_scanner.py scan 192.168.1.1 --preset top100 --out report.json

  Full sweep + port scan on every live host:
      python3 network_scanner.py full 192.168.1.0/24 --preset web
        """,
    )
    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    # ── sweep ──────────────────────────────────────────────
    sw = sub.add_parser("sweep", help="Ping-sweep a CIDR range")
    sw.add_argument("cidr", help="Target range, e.g. 192.168.1.0/24")
    sw.add_argument("--threads", type=int, default=50, help="Parallel threads (default 50)")
    sw.add_argument("--timeout", type=float, default=1.0, help="Ping timeout seconds (default 1.0)")
    sw.add_argument("--out", metavar="FILE", help="Save results as JSON")

    # ── scan ───────────────────────────────────────────────
    sc = sub.add_parser("scan", help="Port-scan a single host")
    sc.add_argument("target", help="IP address or hostname")
    sc.add_argument("--ports", metavar="LIST",
                    help="Comma-separated ports, e.g. 22,80,443")
    sc.add_argument("--preset", choices=PORT_PRESETS.keys(), default="top20",
                    help="Port preset (default: top20)")
    sc.add_argument("--threads", type=int, default=100)
    sc.add_argument("--timeout", type=float, default=0.5)
    sc.add_argument("--show-closed", action="store_true", help="Also show closed ports")
    sc.add_argument("--no-os", action="store_true", help="Skip OS guessing")
    sc.add_argument("--out", metavar="FILE", help="Save results as JSON")

    # ── full ───────────────────────────────────────────────
    fl = sub.add_parser("full", help="Sweep + port scan every live host")
    fl.add_argument("cidr", help="Target range, e.g. 192.168.1.0/24")
    fl.add_argument("--ports", metavar="LIST")
    fl.add_argument("--preset", choices=PORT_PRESETS.keys(), default="top20")
    fl.add_argument("--threads", type=int, default=50)
    fl.add_argument("--timeout", type=float, default=0.5)
    fl.add_argument("--out", metavar="FILE", help="Save results as JSON")

    return p

# ─────────────────────────── Command Handlers ───────────────────────────────

def cmd_sweep(args):
    start = time.time()
    live_ips = sweep_network(args.cidr, args.threads, args.timeout)
    elapsed = time.time() - start

    print(f"\n  {'━'*58}")
    if live_ips:
        ok(f"{len(live_ips)} host(s) up in {elapsed:.1f}s:\n")
        for ip in live_ips:
            hostname = get_hostname(ip)
            suffix = f"  ({hostname})" if hostname else ""
            print(f"    {C.GREEN}●{C.RESET}  {ip}{C.DIM}{suffix}{C.RESET}")
    else:
        warn("No live hosts found.")

    if args.out:
        save_json({"cidr": args.cidr, "live_hosts": live_ips,
                   "scan_time": datetime.now().isoformat()}, args.out)

def cmd_scan(args):
    # Resolve target
    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        err(f"Cannot resolve '{args.target}'")
        sys.exit(1)

    # Build port list
    if args.ports:
        ports = [int(p.strip()) for p in args.ports.split(",")]
    else:
        ports = PORT_PRESETS[args.preset]

    info(f"Scanning {ip}  —  {len(ports)} ports  ({args.preset if not args.ports else 'custom'})")
    start = time.time()
    results = scan_ports(ip, ports, args.threads, args.timeout, args.show_closed)
    elapsed = time.time() - start

    hostname = get_hostname(ip)
    mac      = get_mac(ip)
    os_guess = guess_os_by_ttl(ip) if not args.no_os else "skipped"

    open_count = sum(1 for r in results if r["state"] == "open")
    print_host_report(ip, results, hostname, mac, os_guess)
    print(f"\n  {C.DIM}Scan finished in {elapsed:.2f}s — {open_count} open port(s){C.RESET}\n")

    if args.out:
        save_json({"target": ip, "hostname": hostname, "mac": mac,
                   "os_guess": os_guess, "ports": results,
                   "scan_time": datetime.now().isoformat()}, args.out)

def cmd_full(args):
    # 1. Sweep
    print(f"\n{C.BOLD}  Phase 1: Host Discovery{C.RESET}")
    live_ips = sweep_network(args.cidr, args.threads, timeout=1.0)
    if not live_ips:
        warn("No live hosts — aborting.")
        return

    ok(f"{len(live_ips)} live host(s) found\n")

    # 2. Port-scan each
    print(f"{C.BOLD}  Phase 2: Port Scanning{C.RESET}")
    ports = [int(p.strip()) for p in args.ports.split(",")] if args.ports else PORT_PRESETS[args.preset]
    all_results = []

    for ip in live_ips:
        info(f"Scanning {ip} …")
        results  = scan_ports(ip, ports, threads=100, timeout=args.timeout)
        hostname = get_hostname(ip)
        mac      = get_mac(ip)
        os_guess = guess_os_by_ttl(ip)
        print_host_report(ip, results, hostname, mac, os_guess)
        all_results.append({"ip": ip, "hostname": hostname, "mac": mac,
                             "os_guess": os_guess, "ports": results})

    if args.out:
        save_json({"cidr": args.cidr, "hosts": all_results,
                   "scan_time": datetime.now().isoformat()}, args.out)
        print()

# ─────────────────────────── Entry Point ────────────────────────────────────

def main():
    print(BANNER)
    parser = build_parser()
    args   = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(0)

    print(f"  {C.DIM}Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{C.RESET}\n")

    if args.command == "sweep":
        cmd_sweep(args)
    elif args.command == "scan":
        cmd_scan(args)
    elif args.command == "full":
        cmd_full(args)

if __name__ == "__main__":
    main()
