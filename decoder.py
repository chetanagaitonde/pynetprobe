"""
decoder.py — Layer-by-layer protocol decoder for PyNetProbe
Decodes Ethernet → IP → TCP/UDP/ICMP → Application layer
"""

from colorama import Fore, Style, init
init(autoreset=True)

# Human-readable TCP flag mapping
TCP_FLAGS = {
    "F": "FIN",
    "S": "SYN",
    "R": "RST",
    "P": "PSH",
    "A": "ACK",
    "U": "URG",
    "E": "ECE",
    "C": "CWR",
}

# Common port → service name mapping
PORT_SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet",
    25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 5900: "VNC",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}


def get_service(port):
    return PORT_SERVICES.get(port, f"port/{port}")


def decode_flags(flags_str):
    if not flags_str:
        return ""
    return " | ".join([TCP_FLAGS.get(f, f) for f in str(flags_str)])


def decode_packet(packet):
    """
    Decode a Scapy packet layer by layer.
    Returns a dict with all decoded fields and a formatted string for display.
    """
    from scapy.all import IP, TCP, UDP, ICMP, ARP, DNS, Raw, Ether

    result = {
        "src_ip": None, "dst_ip": None,
        "src_port": None, "dst_port": None,
        "protocol": "UNKNOWN",
        "length": len(packet),
        "flags": "",
        "info": "",
        "layers": [],
    }

    lines = []

    # ── Layer 2: Ethernet ──────────────────────────────────────────
    if packet.haslayer(Ether):
        eth = packet[Ether]
        result["layers"].append("Ethernet")
        lines.append(
            f"{Fore.CYAN}[ETH]{Style.RESET_ALL} "
            f"{eth.src} → {eth.dst}  "
            f"Type: 0x{eth.type:04X}"
        )

    # ── Layer 2.5: ARP ────────────────────────────────────────────
    if packet.haslayer(ARP):
        arp = packet[ARP]
        op = "REQUEST" if arp.op == 1 else "REPLY"
        result["protocol"] = "ARP"
        result["src_ip"] = arp.psrc
        result["dst_ip"] = arp.pdst
        result["layers"].append("ARP")
        lines.append(
            f"{Fore.YELLOW}[ARP]{Style.RESET_ALL} {op}  "
            f"{arp.psrc} ({arp.hwsrc}) → {arp.pdst}  "
        )
        result["info"] = f"ARP {op}: who has {arp.pdst}? tell {arp.psrc}"

    # ── Layer 3: IP ───────────────────────────────────────────────
    if packet.haslayer(IP):
        ip = packet[IP]
        result["src_ip"] = ip.src
        result["dst_ip"] = ip.dst
        result["layers"].append("IP")
        lines.append(
            f"{Fore.GREEN}[IP] {Style.RESET_ALL} "
            f"{ip.src} → {ip.dst}  "
            f"TTL:{ip.ttl}  Len:{ip.len}  Proto:{ip.proto}"
        )

        # ── Layer 4: TCP ─────────────────────────────────────────
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            flags_decoded = decode_flags(tcp.flags)
            service_src = get_service(tcp.sport)
            service_dst = get_service(tcp.dport)
            result["protocol"] = "TCP"
            result["src_port"] = tcp.sport
            result["dst_port"] = tcp.dport
            result["flags"] = flags_decoded
            result["layers"].append("TCP")

            color = Fore.MAGENTA if tcp.dport in [80, 443, 8080] else Fore.WHITE
            lines.append(
                f"{color}[TCP]{Style.RESET_ALL} "
                f"{tcp.sport}({service_src}) → {tcp.dport}({service_dst})  "
                f"Flags:[{flags_decoded}]  Seq:{tcp.seq}  Ack:{tcp.ack}"
            )

            # ── Application: HTTP ─────────────────────────────────
            if packet.haslayer(Raw):
                payload = packet[Raw].load
                try:
                    decoded = payload.decode("utf-8", errors="ignore")
                    if decoded.startswith(("GET ", "POST ", "HTTP/", "PUT ", "DELETE ")):
                        first_line = decoded.split("\r\n")[0]
                        result["protocol"] = "HTTP"
                        result["info"] = first_line
                        lines.append(f"{Fore.RED}[HTTP]{Style.RESET_ALL} {first_line}")
                except Exception:
                    pass

        # ── Layer 4: UDP ─────────────────────────────────────────
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            service_dst = get_service(udp.dport)
            result["protocol"] = "UDP"
            result["src_port"] = udp.sport
            result["dst_port"] = udp.dport
            result["layers"].append("UDP")
            lines.append(
                f"{Fore.BLUE}[UDP]{Style.RESET_ALL} "
                f"{udp.sport} → {udp.dport}({service_dst})  "
                f"Len:{udp.len}"
            )

            # ── Application: DNS ──────────────────────────────────
            if packet.haslayer(DNS):
                dns = packet[DNS]
                result["layers"].append("DNS")
                if dns.qr == 0 and dns.qdcount > 0:   # DNS query
                    try:
                        qname = dns.qd.qname.decode("utf-8").rstrip(".")
                        qtype = {1: "A", 28: "AAAA", 15: "MX", 2: "NS",
                                 5: "CNAME", 16: "TXT"}.get(dns.qd.qtype, str(dns.qd.qtype))
                        result["protocol"] = "DNS"
                        result["info"] = f"Query {qtype} {qname}"
                        lines.append(
                            f"{Fore.CYAN}[DNS]{Style.RESET_ALL} "
                            f"Query {qtype} → {qname}"
                        )
                        return result, lines, ("dns", qname, qtype)
                    except Exception:
                        pass
                elif dns.qr == 1:                      # DNS response
                    result["protocol"] = "DNS"
                    lines.append(f"{Fore.CYAN}[DNS]{Style.RESET_ALL} Response  answers:{dns.ancount}")

        # ── Layer 4: ICMP ─────────────────────────────────────────
        elif packet.haslayer(ICMP):
            icmp = packet[ICMP]
            icmp_types = {0: "Echo Reply", 3: "Dest Unreachable",
                          8: "Echo Request", 11: "Time Exceeded"}
            icmp_desc = icmp_types.get(icmp.type, f"Type {icmp.type}")
            result["protocol"] = "ICMP"
            result["layers"].append("ICMP")
            result["info"] = icmp_desc
            lines.append(
                f"{Fore.YELLOW}[ICMP]{Style.RESET_ALL} "
                f"{icmp_desc}  Code:{icmp.code}"
            )

    return result, lines, None