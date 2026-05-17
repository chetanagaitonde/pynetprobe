"""
findings.py — Automated Findings Analyst for PyNetProbe
Interprets raw session data and generates human-readable security findings.
This is what separates a data display tool from an analyst tool.
"""

# Known public DNS resolvers — direct queries to these bypass router DNS
PUBLIC_DNS = {
    "8.8.8.8":    "Google Public DNS",
    "8.8.4.4":    "Google Public DNS (secondary)",
    "1.1.1.1":    "Cloudflare DNS",
    "1.0.0.1":    "Cloudflare DNS (secondary)",
    "4.2.2.2":    "Level3/Lumen Public DNS",
    "4.2.2.1":    "Level3/Lumen Public DNS",
    "9.9.9.9":    "Quad9 DNS",
    "208.67.222.222": "OpenDNS",
}

# Ports with security relevance — seen in traffic = worth flagging
NOTABLE_PORTS = {
    21:   ("FTP",         "MEDIUM", "Plaintext file transfer — credentials sent unencrypted"),
    23:   ("Telnet",      "HIGH",   "Plaintext remote access — highly insecure, should not appear on modern networks"),
    53:   ("DNS",         "INFO",   "DNS traffic — check for direct queries bypassing router"),
    80:   ("HTTP",        "LOW",    "Unencrypted web traffic — data visible to network observers"),
    137:  ("NetBIOS-NS",  "MEDIUM", "Windows NetBIOS Name Service — legacy protocol, common lateral movement vector in enterprise attacks"),
    138:  ("NetBIOS-DGM", "MEDIUM", "NetBIOS Datagram Service — can leak Windows machine names"),
    139:  ("NetBIOS-SSN", "MEDIUM", "NetBIOS Session Service — legacy SMB, associated with EternalBlue exploits"),
    445:  ("SMB",         "HIGH",   "Server Message Block — high-value attack target, EternalBlue/WannaCry vector"),
    1900: ("SSDP/UPnP",   "LOW",    "Universal Plug and Play — device discovery, can be abused for DDoS amplification"),
    3389: ("RDP",         "HIGH",   "Remote Desktop Protocol — brute-force target, should not be exposed externally"),
    5355: ("LLMNR",       "MEDIUM", "Link-Local Multicast Name Resolution — Windows fallback DNS, exploitable for credential theft via responder attacks"),
    8080: ("HTTP-Alt",    "LOW",    "Alternative HTTP port — may indicate proxy or dev server"),
    11111:("Unknown",     "MEDIUM", "Uncommon port — warrants investigation"),
}

# Known cloud/CDN IP ranges (simplified — by prefix)
CLOUD_PREFIXES = {
    "104.208": "Microsoft Azure",
    "20.42":   "Microsoft Azure",
    "51.105":  "Microsoft Azure",
    "162.159": "Cloudflare CDN",
    "166.108": "Unknown external host",
    "119.8":   "Huawei Cloud",
    "82.178":  "OVH / European hosting",
}


def identify_cloud(ip):
    for prefix, name in CLOUD_PREFIXES.items():
        if ip.startswith(prefix):
            return name
    return None


def analyse(summary_data):
    """
    Takes the session summary dict from database.get_summary()
    and returns a list of Finding dicts.
    """
    findings = []

    talkers   = summary_data.get("top_talkers", [])
    ports     = summary_data.get("top_ports", [])
    dns       = summary_data.get("dns_queries", [])
    protocols = summary_data.get("protocol_counts", [])
    total     = summary_data.get("total_packets", 0)

    # ── Finding 1: Direct public DNS queries ──────────────────────
    public_dns_found = []
    for ip, count in talkers:
        if ip in PUBLIC_DNS:
            public_dns_found.append((ip, PUBLIC_DNS[ip], count))

    if public_dns_found:
        details = "; ".join([f"{ip} ({name}, {count} packets)" for ip, name, count in public_dns_found])
        findings.append({
            "title":    "Direct Public DNS Queries Detected",
            "severity": "MEDIUM",
            "detail":   (
                f"Traffic to public DNS resolvers was observed: {details}. "
                f"This means the host is bypassing the router's DNS server and querying external resolvers directly. "
                f"While common on home networks, in enterprise environments this can indicate DNS policy bypass, "
                f"DNS-over-HTTPS misconfiguration, or a host configured to evade local DNS monitoring."
            ),
            "recommendation": "Verify this is intentional. In a managed network, enforce DNS through a controlled resolver and block direct port 53 egress to external IPs.",
        })

    # ── Finding 2: Notable ports observed ─────────────────────────
    for port, count in ports:
        if port in NOTABLE_PORTS:
            service, severity, description = NOTABLE_PORTS[port]
            if severity in ("HIGH", "MEDIUM"):
                findings.append({
                    "title":    f"Notable Port Observed: {port}/{service}",
                    "severity": severity,
                    "detail":   (
                        f"Port {port} ({service}) had {count} packets during this session. "
                        f"{description}."
                    ),
                    "recommendation": (
                        f"Verify that port {port} traffic is expected and authorised. "
                        f"If not required, consider firewall rules to restrict this protocol."
                    ),
                })

    # ── Finding 3: Cloud infrastructure identified ────────────────
    cloud_hosts = []
    for ip, count in talkers:
        cloud = identify_cloud(ip)
        if cloud:
            cloud_hosts.append((ip, cloud, count))

    if cloud_hosts:
        details = "; ".join([f"{ip} ({cloud}, {count} pkts)" for ip, cloud, count in cloud_hosts])
        findings.append({
            "title":    "External Cloud Infrastructure Identified",
            "severity": "INFO",
            "detail":   (
                f"Traffic to known cloud/CDN infrastructure was detected: {details}. "
                f"This is expected for modern applications but documents the network's external dependencies."
            ),
            "recommendation": "Maintain an asset register of expected cloud endpoints. Unexpected new cloud IPs may indicate shadow IT or exfiltration.",
        })

    # ── Finding 4: UNKNOWN protocol volume ────────────────────────
    for proto, count in protocols:
        if proto == "UNKNOWN" and total > 0:
            pct = count / total * 100
            if pct > 20:
                findings.append({
                    "title":    f"High Volume of Undecoded Traffic ({pct:.0f}%)",
                    "severity": "INFO",
                    "detail":   (
                        f"{count} of {total} packets ({pct:.0f}%) were logged as UNKNOWN protocol. "
                        f"This is primarily IPv6 traffic (EtherType 0x86DD) which the current decoder does not fully process, "
                        f"as well as non-standard Ethernet frame types. "
                        f"These packets are logged for volume analysis but their payloads are not decoded."
                    ),
                    "recommendation": "Implement an IPv6 decoder to gain full visibility. Use --filter 'ip' to restrict capture to IPv4 only if IPv6 analysis is not required.",
                })

    # ── Finding 5: DNS telemetry observed ─────────────────────────
    telemetry_domains = [
        "mobile.events.data.microsoft.com",
        "vortex.data.microsoft.com",
        "telemetry.microsoft.com",
        "settings-win.data.microsoft.com",
    ]
    found_telemetry = [q for q, _ in dns if any(t in q for t in telemetry_domains)]
    if found_telemetry:
        findings.append({
            "title":    "Windows Telemetry Traffic Observed",
            "severity": "INFO",
            "detail":   (
                f"DNS queries to Microsoft telemetry endpoints were observed: {', '.join(found_telemetry)}. "
                f"This is standard Windows 10/11 background behaviour but documents that host data is being "
                f"transmitted to Microsoft infrastructure without explicit user action."
            ),
            "recommendation": "If operating in a privacy-sensitive environment, review Windows telemetry settings (Settings → Privacy → Diagnostics). Group Policy can disable this in enterprise deployments.",
        })

    # ── Finding 6: LLMNR/NetBIOS exposure ─────────────────────────
    risky_ports = {p for p, _ in ports}
    if 5355 in risky_ports or 137 in risky_ports:
        findings.append({
            "title":    "LLMNR/NetBIOS Name Resolution Active",
            "severity": "MEDIUM",
            "detail":   (
                "Link-Local Multicast Name Resolution (port 5355) and/or NetBIOS (port 137) traffic was detected. "
                "These are Windows fallback name resolution protocols used when DNS fails. "
                "They are routinely exploited by the Responder tool to perform credential theft: "
                "an attacker on the same network can respond to LLMNR/NetBIOS queries and capture NTLMv2 hashes."
            ),
            "recommendation": "Disable LLMNR and NetBIOS over TCP/IP via Group Policy if not required. This is a standard hardening step in CIS Benchmarks and SANS network security guides.",
        })

    if not findings:
        findings.append({
            "title":    "No Significant Findings",
            "severity": "INFO",
            "detail":   "No notable security observations were identified in this capture session.",
            "recommendation": "Increase capture duration or packet count for more comprehensive analysis.",
        })

    return findings