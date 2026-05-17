# 🛡️ PyNetProbe — Network Packet Analyser & Forensic Reporter

![Python](https://img.shields.io/badge/Python-3.14+-3776AB?style=flat-square&logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-2.x-009933?style=flat-square)
![SQLite](https://img.shields.io/badge/Storage-SQLite-003B57?style=flat-square&logo=sqlite)
![Findings](https://img.shields.io/badge/Auto--Findings-6%20detection%20rules-00d4aa?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-lightgrey?style=flat-square)

A modular, real-time **network packet capture, protocol decoder, and forensic analyst** built in Python using Scapy. PyNetProbe captures live traffic from any network interface, decodes it layer by layer (Ethernet → IP → TCP/UDP/ICMP/DNS/HTTP), logs sessions to SQLite, detects anomalies in real time, automatically interprets findings with security context, and generates a professional HTML forensic report — all from the command line.

> **Different from ML-based NIDS:** This tool uses no machine learning or pre-labelled datasets. It works through deterministic protocol decoding, stateful rule-based detection, and a contextual findings engine — the same foundational methodology used in Wireshark, Zeek, and Suricata.

---

## 📌 Architecture — 6-File Modular Design

```
pynetprobe/
├── main.py       # Entry point — CLI, capture loop, orchestration
├── decoder.py    # Layer-by-layer protocol decoder (Eth/IP/TCP/UDP/ICMP/DNS/HTTP)
├── anomaly.py    # Stateful real-time anomaly detection engine (4 modules)
├── database.py   # SQLite schema + session logging + summary queries
├── reporter.py   # HTML forensic report generator
└── findings.py   # Automated analyst — interprets data into security findings
```

Each module has a single responsibility. The decoder does not know about the database. The anomaly engine does not know about the report. This mirrors the architecture of production security tools: a capture layer, a parsing layer, a detection layer, and a reporting layer.

---

##  What It Does

| Capability | Detail |
|---|---|
| **Live packet capture** | Raw frame capture off any interface via Scapy + Npcap |
| **Protocol decoding** | Ethernet → IP → TCP/UDP/ICMP → DNS/HTTP, colour-coded in terminal |
| **Real-time anomaly detection** | Port scans, ARP spoofing, SYN floods, DNS rate anomalies |
| **Automated findings engine** | Interprets captured data into actionable security findings with severity ratings and recommendations |
| **Session persistence** | Full packet log, anomaly log, DNS query log in SQLite |
| **Forensic HTML report** | Single-file report, opens in any browser, no server required |
| **BPF filter support** | Standard Berkeley Packet Filter expressions for targeted capture |

---

## 🚨 Anomaly Detection Engine (`anomaly.py`)

Four independent stateful detection modules run on every packet:

| Module | Trigger | Severity |
|---|---|---|
| **Port Scan** | Single source contacts 15+ unique ports within 60s | HIGH |
| **ARP Spoofing** | Known IP claims a new MAC address | CRITICAL |
| **SYN Flood** | 50+ SYN-only packets from one source within 10s | HIGH |
| **DNS Rate Anomaly** | 30+ DNS queries from one source within 60s | MEDIUM |

---

## 🔍 Findings Engine (`findings.py`)

Beyond raw anomaly detection, PyNetProbe includes an analyst layer that interprets session data into contextualised security findings. Based on a real capture of my home network, the findings engine automatically identified:

**1. Direct Public DNS Queries — MEDIUM**
Traffic observed to `8.8.8.8` (Google DNS) and `4.2.2.2` (Level3 DNS) — the host bypasses the router's DNS resolver and queries external servers directly. In enterprise environments this can indicate DNS policy bypass or evasion of local DNS monitoring.

**2. LLMNR/NetBIOS Name Resolution Active — MEDIUM**
Ports 137 (NetBIOS-NS) and 5355 (LLMNR) observed in traffic. These are Windows fallback name resolution protocols routinely exploited by the Responder tool for NTLMv2 credential theft. This is a standard finding in penetration tests.

**3. Windows Telemetry Traffic — INFO**
`mobile.events.data.microsoft.com` queried during passive capture — background Windows telemetry transmitting data without user action, identifiable purely from DNS logs.

**4. External Cloud Infrastructure Mapped — INFO**
Live capture identified `104.208.16.95` (Microsoft Azure), `162.159.138.52` (Cloudflare CDN), `82.178.158.114` (OVH European hosting) — external dependencies documented automatically.

> These findings were generated automatically by the tool from a real home network capture. No manual analysis was required.

---

## 📊 Real Capture Data

Two capture sessions on a live home network (Windows 11, home broadband):

### Session 1 — DNS-filtered capture
```
Command  : python main.py --count 150 --filter "udp port 53"
Packets  : 364 total (DB cumulative)
Protocols: DNS (64), TCP (79), UDP (8), ARP (3), ICMP (1)
Top port : 53 (DNS) — 47 packets
DNS seen : dns.google, mobile.events.data.microsoft.com,
           main.vscode-cdn.net, config.edge.skype.com,
           claude.ai, ctldl.windowsupdate.com
```

### Session 2 — Broad 500-packet capture
```
Command  : python main.py --count 500
Packets  : 749 total (DB cumulative)
Protocols: TCP (219), UDP (183), DNS (97), ARP (12), ICMP (1)
Top ports: 443/HTTPS (122), 53/DNS (109), 137/NetBIOS (37), 5355/LLMNR (26)
Ext IPs  : 8.8.8.8 (Google DNS), 4.2.2.2 (Level3 DNS),
           104.208.16.95 (Azure), 162.159.138.52 (Cloudflare)
```

---

## 🔍 Protocol Decoder — Layer Stack

```
Raw frame off wire
    │
    ├── Layer 2  : Ethernet   (src/dst MAC, EtherType)
    ├── Layer 2.5: ARP        (REQUEST/REPLY, IP↔MAC — feeds ARP spoof detector)
    ├── Layer 3  : IPv4       (src/dst IP, TTL, protocol field)
    │
    ├── Layer 4a : TCP        (ports, flags [SYN/ACK/FIN/RST/PSH], seq/ack)
    │   ├── HTTP              (method + URL from Raw payload inspection)
    │   └── TLS/HTTPS         (port 443 identified; payload encrypted)
    │
    ├── Layer 4b : UDP        (ports, length)
    │   └── DNS               (query name, type A/AAAA/MX/NS/CNAME/TXT)
    │
    └── Layer 4c : ICMP       (Echo Req/Reply, Dest Unreachable, Time Exceeded)
```

---

## 🚀 Setup & Usage

### Prerequisites
- Python 3.7+
- **Npcap** (Windows) — [npcap.com](https://npcap.com), install with *WinPcap API-compatible mode* ticked
- Run as **Administrator** (required for raw socket access on Windows)

### Installation
```bash
git clone https://github.com/YOUR_USERNAME/pynetprobe.git
cd pynetprobe
python -m venv venv
venv\Scripts\activate.bat        # Windows CMD
pip install scapy colorama tabulate jinja2 psutil
```

### Usage
```bash
# List available network interfaces
python main.py --list-ifaces

# General capture — 300 packets
python main.py --count 300

# DNS-only capture — see every domain your machine queries
python main.py --count 150 --filter "udp port 53"

# TCP only — focus on connection-oriented traffic
python main.py --count 500 --filter "tcp"

# Target a specific host
python main.py --count 200 --filter "host 192.168.1.1"

# Regenerate HTML report from existing DB (no new capture)
python main.py --report-only
```

### Output per session
- Terminal: colour-coded live packet stream, real-time anomaly alerts
- `pynetprobe_sessions.db`: full SQLite session log (packets, anomalies, DNS)
- `pynetprobe_report.html`: open in any browser — forensic report with findings

---

## 📋 HTML Report Sections

| Section | Content |
|---|---|
| Summary | Total packets, anomalies, findings, unique IPs, DNS queries |
| **Analyst Findings** | Auto-generated findings with severity, detail, and recommendations |
| Real-time Anomalies | Port scans / ARP spoof / SYN flood alerts from live detection |
| Protocol Distribution | Protocol breakdown with proportional bars |
| Top Talkers | Most active source IPs ranked by packet count |
| Destination Ports | Most contacted ports — reveals active services |
| DNS Queries | All queried domains ranked by frequency |

---

## ⚠️ Limitations & Future Work

- **IPv6 not decoded** — EtherType 0x86DD packets log as UNKNOWN (known gap; use `--filter "ip"` to restrict to IPv4)
- **No PCAP export** — sessions stored in SQLite, not compatible with Wireshark natively
- **Single-interface capture** — does not aggregate across multiple interfaces simultaneously

**Planned improvements:**
- [ ] IPv6 full decoder
- [ ] JA3 TLS fingerprinting (identify client software from TLS handshake without decrypting)
- [ ] PCAP export for Wireshark compatibility
- [ ] Real-time Flask + WebSocket live dashboard
- [ ] GeoIP resolution (map IPs to country/ASN automatically)
- [ ] SMTP and FTP application-layer decoders

---

## 🛠️ Stack

| Tool | Purpose |
|---|---|
| Python 3.14 | Core language |
| Scapy | Raw packet capture + protocol dissection |
| Npcap | Windows raw socket driver |
| SQLite (`sqlite3`) | Session persistence |
| colorama | Colour-coded terminal output |
| Python string templating | HTML report (zero frontend dependencies) |

---

## 📚 References

- [Scapy Documentation](https://scapy.readthedocs.io/)
- [RFC 793 — TCP](https://datatracker.ietf.org/doc/html/rfc793)
- [RFC 826 — ARP](https://datatracker.ietf.org/doc/html/rfc826)
- [RFC 1035 — DNS](https://datatracker.ietf.org/doc/html/rfc1035)
- LLMNR exploitation: [Responder tool documentation](https://github.com/lgandx/Responder)
- [BPF Filter Syntax Reference](https://biot.com/capstats/bpf.html)

---

## ⚠️ Legal Notice

Intended only for networks you own or have explicit written permission to monitor. Packet capture without authorisation is illegal. Tested exclusively on a personal home network for educational purposes.

---

## 👤 Author

**Chetana Gaitonde**  
Cybersecurity Student | MIT WPU  

[LinkedIn](https://www.linkedin.com/in/chetana-gaitonde-4682802bb/) · [Email](mailto:gaitondechetana@gmail.com)


---

*Part of a defensive security portfolio. See also:*
*→ [Multi-Attack NIDS — CICIDS2017](https://github.com/YOUR_USERNAME/network-ids-ml) — ML-based intrusion detection across 15 attack classes, 2.8M records*