"""
anomaly.py — Real-time anomaly detection for PyNetProbe
Detects: Port scans, ARP spoofing, DNS anomalies, SYN floods
"""

from collections import defaultdict
from datetime import datetime, timedelta
from colorama import Fore, Style


class AnomalyDetector:
    def __init__(self):
        # Port scan detection: track unique dst_ports per src_ip per minute
        self.port_scan_tracker  = defaultdict(set)     # src_ip → {ports}
        self.port_scan_times    = defaultdict(list)    # src_ip → [timestamps]
        self.PORT_SCAN_THRESHOLD = 15                  # ports in window = scan

        # ARP spoofing: track ip → mac mappings
        self.arp_table          = {}                   # ip → mac
        
        # SYN flood: count SYN packets per src per window
        self.syn_tracker        = defaultdict(list)    # src_ip → [timestamps]
        self.SYN_FLOOD_THRESHOLD = 50                  # SYNs per 10s = flood

        # DNS: track query rate per src
        self.dns_tracker        = defaultdict(list)    # src_ip → [timestamps]
        self.DNS_THRESHOLD       = 30                  # queries per 60s

        self.alerts             = []
        self.WINDOW             = 60                   # seconds for rate windows

    def _prune(self, times_list, window_seconds=60):
        cutoff = datetime.now() - timedelta(seconds=window_seconds)
        return [t for t in times_list if t > cutoff]

    def check_port_scan(self, src_ip, dst_port):
        if dst_port is None:
            return None

        now = datetime.now()
        self.port_scan_times[src_ip] = self._prune(self.port_scan_times[src_ip])
        self.port_scan_times[src_ip].append(now)
        self.port_scan_tracker[src_ip].add(dst_port)

        unique_ports = len(self.port_scan_tracker[src_ip])
        if unique_ports >= self.PORT_SCAN_THRESHOLD:
            alert = {
                "type": "PORT_SCAN",
                "src_ip": src_ip,
                "dst_ip": "multiple",
                "detail": f"{src_ip} contacted {unique_ports} unique ports — likely port scan",
                "severity": "HIGH",
            }
            # Only alert once per source (reset after alerting)
            self.port_scan_tracker[src_ip] = set()
            return alert
        return None

    def check_arp_spoof(self, src_ip, src_mac):
        if src_ip in self.arp_table:
            known_mac = self.arp_table[src_ip]
            if known_mac != src_mac:
                alert = {
                    "type": "ARP_SPOOF",
                    "src_ip": src_ip,
                    "dst_ip": "-",
                    "detail": (
                        f"ARP SPOOFING DETECTED: IP {src_ip} "
                        f"was {known_mac}, now claims to be {src_mac}"
                    ),
                    "severity": "CRITICAL",
                }
                self.arp_table[src_ip] = src_mac
                return alert
        else:
            self.arp_table[src_ip] = src_mac
        return None

    def check_syn_flood(self, src_ip, flags):
        if "SYN" not in str(flags) or "ACK" in str(flags):
            return None

        now = datetime.now()
        self.syn_tracker[src_ip] = self._prune(self.syn_tracker[src_ip], window_seconds=10)
        self.syn_tracker[src_ip].append(now)

        count = len(self.syn_tracker[src_ip])
        if count >= self.SYN_FLOOD_THRESHOLD:
            alert = {
                "type": "SYN_FLOOD",
                "src_ip": src_ip,
                "dst_ip": "-",
                "detail": f"{src_ip} sent {count} SYN packets in 10s — possible SYN flood",
                "severity": "HIGH",
            }
            self.syn_tracker[src_ip] = []
            return alert
        return None

    def check_dns_anomaly(self, src_ip):
        now = datetime.now()
        self.dns_tracker[src_ip] = self._prune(self.dns_tracker[src_ip])
        self.dns_tracker[src_ip].append(now)

        count = len(self.dns_tracker[src_ip])
        if count >= self.DNS_THRESHOLD:
            alert = {
                "type": "DNS_ANOMALY",
                "src_ip": src_ip,
                "dst_ip": "-",
                "detail": f"{src_ip} made {count} DNS queries in 60s — possible DNS tunnelling or DGA",
                "severity": "MEDIUM",
            }
            self.dns_tracker[src_ip] = []
            return alert
        return None

    def print_alert(self, alert):
        severity_colors = {
            "CRITICAL": Fore.RED,
            "HIGH":     Fore.YELLOW,
            "MEDIUM":   Fore.CYAN,
            "LOW":      Fore.WHITE,
        }
        color = severity_colors.get(alert["severity"], Fore.WHITE)
        print(
            f"\n{color}{'▲'*3} ANOMALY [{alert['severity']}] — {alert['type']} {'▲'*3}{Style.RESET_ALL}"
            f"\n  {alert['detail']}\n"
        )
        self.alerts.append(alert)