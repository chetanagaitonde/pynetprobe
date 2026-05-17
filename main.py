"""
main.py — PyNetProbe Entry Point
Network Packet Analyser & Forensic Reporter
Usage: python main.py [--count N] [--filter FILTER] [--iface IFACE] [--report-only]
"""

import argparse
import sys
import os
from datetime import datetime
from colorama import Fore, Style, init
init(autoreset=True)

from database  import init_db, log_packet, log_anomaly, log_dns
from decoder   import decode_packet
from anomaly   import AnomalyDetector
from reporter  import generate_report


def print_banner():
    print(f"""
{Fore.CYAN}
  ██████╗ ██╗   ██╗███╗   ██╗███████╗████████╗
  ██╔══██╗╚██╗ ██╔╝████╗  ██║██╔════╝╚══██╔══╝
  ██████╔╝ ╚████╔╝ ██╔██╗ ██║█████╗     ██║
  ██╔═══╝   ╚██╔╝  ██║╚██╗██║██╔══╝     ██║
  ██║        ██║   ██║ ╚████║███████╗   ██║
  ╚═╝        ╚═╝   ╚═╝  ╚═══╝╚══════╝   ╚═╝
         ██████╗ ██████╗  ██████╗ ██████╗ ███████╗
         ██╔══██╗██╔══██╗██╔═══██╗██╔══██╗██╔════╝
         ██████╔╝██████╔╝██║   ██║██████╔╝█████╗
         ██╔═══╝ ██╔══██╗██║   ██║██╔══██╗██╔══╝
         ██║     ██║  ██║╚██████╔╝██████╔╝███████╗
         ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚══════╝
{Style.RESET_ALL}
  {Fore.GREEN}Network Packet Analyser & Forensic Reporter{Style.RESET_ALL}
  {Style.DIM}Decodes: Ethernet → IP → TCP/UDP/ICMP/DNS/HTTP{Style.RESET_ALL}
  {Style.DIM}Detects: Port Scans · ARP Spoofing · SYN Floods · DNS Anomalies{Style.RESET_ALL}
""")


def list_interfaces():
    """List available network interfaces."""
    try:
        from scapy.all import get_if_list
        interfaces = get_if_list()
        print(f"\n{Fore.CYAN}Available network interfaces:{Style.RESET_ALL}")
        for i, iface in enumerate(interfaces):
            print(f"  [{i}] {iface}")
        print()
        return interfaces
    except Exception as e:
        print(f"{Fore.RED}Could not list interfaces: {e}{Style.RESET_ALL}")
        return []


def main():
    parser = argparse.ArgumentParser(
        description="PyNetProbe — Network Packet Analyser & Forensic Reporter"
    )
    parser.add_argument("--count",       type=int,   default=200,
                        help="Number of packets to capture (default: 200)")
    parser.add_argument("--filter",      type=str,   default="",
                        help="BPF filter e.g. 'tcp', 'udp port 53', 'host 192.168.1.1'")
    parser.add_argument("--iface",       type=str,   default=None,
                        help="Network interface to capture on (default: auto-detect)")
    parser.add_argument("--report-only", action="store_true",
                        help="Skip capture, just generate report from existing DB")
    parser.add_argument("--list-ifaces", action="store_true",
                        help="List available network interfaces and exit")
    args = parser.parse_args()

    print_banner()

    if args.list_ifaces:
        list_interfaces()
        return

    if args.report_only:
        print(f"{Fore.YELLOW}Report-only mode — reading from existing database...{Style.RESET_ALL}")
        generate_report()
        return

    # Initialise database
    init_db()
    detector = AnomalyDetector()
    packet_count = [0]

    print(f"  {Fore.GREEN}Session started:{Style.RESET_ALL} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  {Fore.GREEN}Capture count:{Style.RESET_ALL}  {args.count} packets")
    print(f"  {Fore.GREEN}BPF Filter:{Style.RESET_ALL}     '{args.filter}' (empty = all traffic)")
    print(f"  {Fore.GREEN}Interface:{Style.RESET_ALL}      {args.iface or 'auto-detect'}")
    print(f"\n  {Style.DIM}Press Ctrl+C at any time to stop and generate report{Style.RESET_ALL}\n")
    print(f"  {'─'*65}\n")

    def process_packet(packet):
        packet_count[0] += 1

        # Decode all layers
        result, lines, dns_info = decode_packet(packet)

        # Print packet number header
        print(f"{Style.DIM}  #{packet_count[0]:04d} ─────────────────────────────────────{Style.RESET_ALL}")
        for line in lines:
            print(f"    {line}")

        # Log to database
        log_packet(
            src_ip   = result["src_ip"] or "",
            dst_ip   = result["dst_ip"] or "",
            src_port = result["src_port"],
            dst_port = result["dst_port"],
            protocol = result["protocol"],
            length   = result["length"],
            flags    = result["flags"],
            info     = result["info"],
        )

        # Log DNS query if present
        if dns_info:
            _, qname, qtype = dns_info
            log_dns(result["src_ip"] or "", qname, qtype)
            alert = detector.check_dns_anomaly(result["src_ip"] or "")
            if alert:
                detector.print_alert(alert)
                log_anomaly(**alert)

        # Anomaly checks
        if result["src_ip"]:
            # Port scan check
            alert = detector.check_port_scan(result["src_ip"], result["dst_port"])
            if alert:
                detector.print_alert(alert)
                log_anomaly(**alert)

            # SYN flood check
            if result["protocol"] == "TCP":
                alert = detector.check_syn_flood(result["src_ip"], result["flags"])
                if alert:
                    detector.print_alert(alert)
                    log_anomaly(**alert)

        # ARP spoof check
        try:
            from scapy.all import ARP
            if packet.haslayer(ARP):
                arp = packet[ARP]
                alert = detector.check_arp_spoof(arp.psrc, arp.hwsrc)
                if alert:
                    detector.print_alert(alert)
                    log_anomaly(**alert)
        except Exception:
            pass

        print()

    # ── Start capture ─────────────────────────────────────────────
    try:
        from scapy.all import sniff
        print(f"  {Fore.CYAN}Starting capture...{Style.RESET_ALL}\n")
        sniff(
            iface=args.iface,
            filter=args.filter,
            prn=process_packet,
            store=False,      # don't store in memory — saves RAM
            stop_filter=lambda p: packet_count[0] >= args.count
        )
    except KeyboardInterrupt:
        print(f"\n\n  {Fore.YELLOW}Capture interrupted by user.{Style.RESET_ALL}")
    except Exception as e:
        print(f"\n{Fore.RED}Capture error: {e}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Tip: Run VSCode as Administrator (right-click → Run as administrator){Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Tip: Run --list-ifaces to see available interfaces{Style.RESET_ALL}")

    # ── Generate report ───────────────────────────────────────────
    print(f"\n  {'─'*65}")
    print(f"  {Fore.GREEN}Capture complete.{Style.RESET_ALL} {packet_count[0]} packets processed.")
    print(f"  Anomalies flagged: {len(detector.alerts)}")
    print()
    generate_report()


if __name__ == "__main__":
    main()
