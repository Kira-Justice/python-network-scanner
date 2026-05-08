# Python Network Scanner

A command-line network reconnaissance tool built for learning IP scanning,
host discovery, and port enumeration concepts on Kali Linux.

> ⚠️ **Legal Notice** — Only scan networks you own or have explicit written
> permission to test. Unauthorized scanning may violate laws in your jurisdiction.

---

## Features

| Module | What it does |
|---|---|
| **Ping Sweep** | Discovers live hosts in a CIDR range using ICMP |
| **Port Scanner** | TCP connect scan with thread pool for speed |
| **Banner Grabbing** | Grabs service banners from open ports |
| **OS Fingerprinting** | Rough OS guess from ICMP TTL value |
| **Reverse DNS** | Resolves hostnames for discovered IPs |
| **ARP Cache Lookup** | Reads MAC addresses from `/proc/net/arp` |
| **JSON Export** | Saves structured results to a file |

---

## Setup (Kali Linux / VS Code)

```bash
# Python 3.10+ is pre-installed on Kali
python3 --version

# No extra packages needed — only stdlib used
# Clone or place network_scanner.py anywhere, then:
chmod +x network_scanner.py
```

---

## Usage

### 1. Ping-sweep a subnet
```bash
python3 network_scanner.py sweep 192.168.1.0/24
python3 network_scanner.py sweep 10.0.0.0/16 --threads 100 --timeout 0.5
python3 network_scanner.py sweep 192.168.1.0/24 --out hosts.json
```

### 2. Port-scan a single host
```bash
# Default: top-20 well-known ports
python3 network_scanner.py scan 192.168.1.1

# Built-in presets
python3 network_scanner.py scan 192.168.1.1 --preset top100
python3 network_scanner.py scan 192.168.1.1 --preset web
python3 network_scanner.py scan 192.168.1.1 --preset db

# Custom port list
python3 network_scanner.py scan 192.168.1.1 --ports 22,80,443,3306,8080

# Show closed ports too + save report
python3 network_scanner.py scan 192.168.1.1 --show-closed --out scan.json
```

### 3. Full sweep + port scan (all live hosts)
```bash
python3 network_scanner.py full 192.168.1.0/24
python3 network_scanner.py full 192.168.1.0/24 --preset web --out full_report.json
```

---

## Port Presets

| Preset | Ports included |
|---|---|
| `top20` | 20 most common ports (default) |
| `top100` | All ports with known service names |
| `web` | 80, 443, 8080, 8443, 8888, 3000, 5000 |
| `db` | 1433, 1521, 3306, 5432, 6379, 9200, 27017 |
| `all` | 1–65535 (slow!) |

---

## Architecture & Key Concepts

```
network_scanner.py
├── Ping Sweep         → subprocess ping + ThreadPoolExecutor
├── Port Scanner       → socket.connect_ex() TCP connect
├── Banner Grabbing    → socket.recv() on open connection
├── OS Fingerprint     → parse TTL from ping stdout
├── Reverse DNS        → socket.gethostbyaddr()
├── MAC Lookup         → parse /proc/net/arp (Linux only)
└── JSON Reporter      → json.dump() structured output
```

### Why TCP Connect vs Raw Sockets?
Raw SYN scanning (like Nmap's `-sS`) requires root and crafted packets via
`SOCK_RAW`. This tool uses **TCP Connect** (`connect_ex`) which is simpler,
portable, and works without root — ideal for learning.

### Threading Model
Uses `concurrent.futures.ThreadPoolExecutor`. Each port/host probe is an
independent task — thread-safe since each opens its own socket.

---

## Learning Exercises

1. **Add UDP scanning** — try `SOCK_DGRAM` on port 53 (DNS) or 161 (SNMP)
2. **Improve OS detection** — parse more TTL ranges or send crafted TCP packets
3. **Add Nmap integration** — call `subprocess.run(["nmap", ...])` and parse XML
4. **Service version detection** — send protocol-specific probes (e.g., HTTP GET)
5. **Subnet calculator** — use `ipaddress` module to break a range into subnets
6. **CSV export** — add `--format csv` option alongside JSON

---

## Sample Output

```
  [*] Sweeping 192.168.1.0/24  (254 hosts, 50 threads) …
  [████████████████████] 100%  254/254

  [+] 3 host(s) up in 4.2s:

    ●  192.168.1.1   (router.local)
    ●  192.168.1.10  (desktop.local)
    ●  192.168.1.25

  ──────────────────────────────────────────────────────────
  Host:  192.168.1.1  (router.local)
  MAC :  aa:bb:cc:dd:ee:ff
  OS  :  Linux/Unix  (TTL=64)
  ──────────────────────────────────────────────────────────
  PORT     STATE    SERVICE              BANNER
  22       open     SSH                  SSH-2.0-OpenSSH_8.9
  53       open     DNS
  80       open     HTTP
  443      open     HTTPS
```
