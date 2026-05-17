"""
reporter.py — Generates a professional HTML forensic report from session data
Now includes automated findings analysis section.
"""

from datetime import datetime
from database import get_summary
from findings import analyse
import os

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PyNetProbe — Forensic Report</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');
  :root {{
    --bg: #080c14; --panel: #0d1420; --border: #1a2840;
    --accent: #00d4aa; --text: #cbd5e1; --dim: #475569;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ background: var(--bg); color: var(--text); font-family: 'Rajdhani', sans-serif; padding: 2rem; max-width: 1200px; margin: 0 auto; }}

  header {{ border-bottom: 1px solid var(--border); padding-bottom: 1.5rem; margin-bottom: 2rem; }}
  .header-top {{ display: flex; justify-content: space-between; align-items: flex-start; }}
  h1 {{ font-size: 2rem; font-weight: 700; color: var(--accent); letter-spacing: 0.08em; }}
  .sub {{ font-size: 13px; color: var(--dim); font-family: 'Share Tech Mono', monospace; margin-top: 4px; }}
  .report-meta {{ text-align: right; font-family: 'Share Tech Mono', monospace; font-size: 12px; color: var(--dim); }}

  .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
  .stat-card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; text-align: center; }}
  .stat-num {{ font-size: 2rem; font-weight: 700; color: var(--accent); font-family: 'Share Tech Mono', monospace; }}
  .stat-label {{ font-size: 11px; color: var(--dim); margin-top: 4px; text-transform: uppercase; letter-spacing: 0.08em; }}

  section {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; margin-bottom: 1.5rem; }}
  h2 {{ font-size: 1.1rem; font-weight: 700; color: var(--accent); letter-spacing: 0.06em; margin-bottom: 1rem; padding-bottom: 8px; border-bottom: 1px solid var(--border); }}

  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th {{ text-align: left; padding: 8px 12px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--dim); border-bottom: 1px solid var(--border); }}
  td {{ padding: 8px 12px; border-bottom: 1px solid #0f1e30; font-family: 'Share Tech Mono', monospace; }}
  tr:last-child td {{ border-bottom: none; }}
  tr:hover td {{ background: #0f1e30; }}

  .sev {{ display: inline-block; padding: 2px 10px; border-radius: 20px; font-size: 11px; font-weight: 700; }}
  .sev-CRITICAL {{ background: #2d0f0f; color: #f87171; }}
  .sev-HIGH     {{ background: #2d1f0f; color: #fbbf24; }}
  .sev-MEDIUM   {{ background: #0f1f2d; color: #38bdf8; }}
  .sev-LOW      {{ background: #132010; color: #86efac; }}
  .sev-INFO     {{ background: #1a1a2d; color: #a78bfa; }}

  .finding-card {{ border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.25rem; margin-bottom: 1rem; border-left-width: 4px; }}
  .finding-card.CRITICAL {{ border-left-color: #f87171; background: #140808; }}
  .finding-card.HIGH     {{ border-left-color: #fbbf24; background: #14100a; }}
  .finding-card.MEDIUM   {{ border-left-color: #38bdf8; background: #080e14; }}
  .finding-card.LOW      {{ border-left-color: #86efac; background: #081408; }}
  .finding-card.INFO     {{ border-left-color: #a78bfa; background: #0d0a14; }}

  .finding-header {{ display: flex; align-items: center; gap: 10px; margin-bottom: 10px; }}
  .finding-title  {{ font-size: 14px; font-weight: 700; color: #f0f4ff; }}
  .finding-detail {{ font-size: 13px; color: #64748b; line-height: 1.65; margin-bottom: 8px; }}
  .finding-rec    {{ font-size: 12px; color: #475569; background: #0b1018; border-radius: 6px; padding: 8px 12px; border-left: 2px solid var(--accent); }}
  .finding-rec-label {{ font-size: 10px; color: var(--accent); text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 3px; font-weight: 700; }}

  .bar-wrap {{ display: flex; align-items: center; gap: 8px; }}
  .bar {{ height: 6px; background: var(--accent); border-radius: 3px; opacity: 0.7; }}
  footer {{ text-align: center; font-size: 12px; color: var(--dim); margin-top: 2rem; font-family: 'Share Tech Mono', monospace; padding-top: 1rem; border-top: 1px solid var(--border); }}
</style>
</head>
<body>

<header>
  <div class="header-top">
    <div>
      <h1>🛡️ PyNetProbe</h1>
      <div class="sub">Network Packet Analyser · Forensic Session Report</div>
    </div>
    <div class="report-meta">
      Generated: {generated_at}<br>
      Session DB: pynetprobe_sessions.db
    </div>
  </div>
</header>

<div class="stats-grid">
  <div class="stat-card"><div class="stat-num">{total_packets}</div><div class="stat-label">Packets Captured</div></div>
  <div class="stat-card"><div class="stat-num">{total_anomalies}</div><div class="stat-label">Anomalies Detected</div></div>
  <div class="stat-card"><div class="stat-num">{finding_count}</div><div class="stat-label">Findings Generated</div></div>
  <div class="stat-card"><div class="stat-num">{unique_ips}</div><div class="stat-label">Unique Source IPs</div></div>
  <div class="stat-card"><div class="stat-num">{dns_count}</div><div class="stat-label">DNS Queries Logged</div></div>
</div>

<section><h2>🔍 ANALYST FINDINGS</h2>{findings_html}</section>
<section><h2>🚨 REAL-TIME ANOMALIES</h2>{anomaly_table}</section>
<section><h2>📡 PROTOCOL DISTRIBUTION</h2>{protocol_table}</section>
<section><h2>🗣️ TOP TALKERS</h2>{talkers_table}</section>
<section><h2>🔌 TOP DESTINATION PORTS</h2>{ports_table}</section>
<section><h2>🌐 DNS QUERIES (Top 20)</h2>{dns_table}</section>

<footer>PyNetProbe · Network Packet Analyser & Forensic Reporter · Built with Python + Scapy</footer>
</body>
</html>
"""


def build_findings_html(findings):
    if not findings:
        return "<p style='color:#86efac;font-size:13px;'>✅ No findings identified.</p>"
    sorted_findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 99))
    html = ""
    for f in sorted_findings:
        sev = f["severity"]
        html += f"""
        <div class="finding-card {sev}">
          <div class="finding-header">
            <span class="sev sev-{sev}">{sev}</span>
            <span class="finding-title">{f['title']}</span>
          </div>
          <p class="finding-detail">{f['detail']}</p>
          <div class="finding-rec">
            <div class="finding-rec-label">Recommendation</div>
            {f['recommendation']}
          </div>
        </div>"""
    return html


def build_table(headers, rows, bar_col=None, max_val=None):
    if not rows:
        return "<p style='color:#475569;font-size:13px;'>No data recorded.</p>"
    thead = "".join(f"<th>{h}</th>" for h in headers)
    tbody = ""
    for row in rows:
        cells = ""
        for i, cell in enumerate(row):
            if i == bar_col and max_val:
                pct = int((cell / max_val) * 200)
                cells += f"<td><div class='bar-wrap'>{cell}<div class='bar' style='width:{pct}px'></div></div></td>"
            else:
                cells += f"<td>{cell}</td>"
        tbody += f"<tr>{cells}</tr>"
    return f"<table><thead><tr>{thead}</tr></thead><tbody>{tbody}</tbody></table>"


def build_anomaly_table(anomalies):
    if not anomalies:
        return "<p style='color:#86efac;font-size:13px;'>✅ No real-time anomalies triggered during this session.</p>"
    thead = "".join(f"<th>{h}</th>" for h in ["Time", "Type", "Source IP", "Detail", "Severity"])
    tbody = ""
    for row in anomalies:
        _, ts, atype, src, dst, detail, sev = row
        tbody += (f"<tr><td>{ts[:19]}</td><td>{atype}</td><td>{src}</td>"
                  f"<td>{detail}</td><td><span class='sev sev-{sev}'>{sev}</span></td></tr>")
    return f"<table><thead><tr>{thead}</tr></thead><tbody>{tbody}</tbody></table>"


def generate_report(output_path="pynetprobe_report.html"):
    data     = get_summary()
    findings = analyse(data)

    max_proto = data["protocol_counts"][0][1] if data["protocol_counts"] else 1
    max_port  = data["top_ports"][0][1]        if data["top_ports"]       else 1
    max_talk  = data["top_talkers"][0][1]       if data["top_talkers"]     else 1
    max_dns   = data["dns_queries"][0][1]       if data["dns_queries"]     else 1

    html = TEMPLATE.format(
        generated_at   = datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        total_packets  = f"{data['total_packets']:,}",
        total_anomalies= len(data["anomalies"]),
        finding_count  = len(findings),
        unique_ips     = len(data["top_talkers"]),
        dns_count      = len(data["dns_queries"]),
        findings_html  = build_findings_html(findings),
        anomaly_table  = build_anomaly_table(data["anomalies"]),
        protocol_table = build_table(["Protocol", "Packets"], data["protocol_counts"], bar_col=1, max_val=max_proto),
        talkers_table  = build_table(["Source IP", "Packets"], data["top_talkers"], bar_col=1, max_val=max_talk),
        ports_table    = build_table(["Destination Port", "Packets"], data["top_ports"], bar_col=1, max_val=max_port),
        dns_table      = build_table(["Domain Queried", "Count"], data["dns_queries"], bar_col=1, max_val=max_dns),
    )

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"\n✅ Forensic report saved → {os.path.abspath(output_path)}")
    print(f"   Findings generated : {len(findings)}")
    print("   Open in any browser to view.")
    return output_path