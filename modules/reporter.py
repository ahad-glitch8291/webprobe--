"""
modules/reporter.py - Professional HTML report generator for webprobe

LESSON: In bug bounty and professional pentesting, your report
is everything. A finding without clear proof and reproduction
steps is worthless. A good report includes:
  1. What the vulnerability is
  2. Where exactly it was found (URL, parameter)
  3. Proof it works (the payload that triggered it)
  4. What an attacker could do with it
  5. Exactly how to fix it
"""

import os
from datetime import datetime
from colorama import Fore, Style

SEVERITY_ORDER  = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_COLORS = {
    "CRITICAL": "#e74c3c",
    "HIGH":     "#e67e22",
    "MEDIUM":   "#f1c40f",
    "LOW":      "#2ecc71",
    "INFO":     "#3498db",
}

VULN_EXPLANATIONS = {
    "SQL Injection": (
        "Allows attackers to read, modify, or delete database contents. "
        "Can lead to full database dump, authentication bypass, or remote code execution."
    ),
    "Cross-Site Scripting (XSS)": (
        "Allows attackers to inject malicious scripts into pages viewed by other users. "
        "Can lead to session hijacking, credential theft, or malware distribution."
    ),
    "Sensitive File Exposure": (
        "Sensitive files are publicly accessible. May contain credentials, "
        "API keys, source code, or database connection strings."
    ),
    "Restricted Resource Detected": (
        "A restricted resource was detected. While currently protected, "
        "its existence may aid further attacks."
    ),
}

REMEDIATION = {
    "SQL Injection": (
        "Use parameterized queries (prepared statements). "
        "Never concatenate user input into SQL strings. "
        "Apply principle of least privilege on database accounts."
    ),
    "Cross-Site Scripting (XSS)": (
        "HTML-encode all user input before rendering. "
        "Implement Content Security Policy (CSP) headers. "
        "Use frameworks that auto-escape output (React, Django templates)."
    ),
    "Sensitive File Exposure": (
        "Remove sensitive files from web root. "
        "Add rules to .htaccess or nginx config to block access. "
        "Use .gitignore to prevent committing secrets."
    ),
    "Restricted Resource Detected": (
        "Verify access controls are properly configured. "
        "Consider removing or relocating sensitive endpoints."
    ),
}


def severity_badge(sev):
    color = SEVERITY_COLORS.get(sev, "#888")
    text_color = "#000" if sev == "MEDIUM" else "#fff"
    return (f'<span style="background:{color};color:{text_color};'
            f'padding:3px 10px;border-radius:4px;font-size:12px;'
            f'font-weight:bold">{sev}</span>')


def count_by_severity(findings):
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = f.get("severity", "INFO")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def generate_report(target, results, output_dir):
    timestamp   = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    pages       = results.get("pages", [])
    all_findings = results.get("findings", [])

    # Sort findings by severity
    all_findings.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity", "INFO"), 4))
    counts = count_by_severity(all_findings)

    # Overall risk level
    if counts["CRITICAL"] > 0:
        risk_level, risk_color = "CRITICAL RISK", "#e74c3c"
    elif counts["HIGH"] > 0:
        risk_level, risk_color = "HIGH RISK",     "#e67e22"
    elif counts["MEDIUM"] > 0:
        risk_level, risk_color = "MEDIUM RISK",   "#f1c40f"
    else:
        risk_level, risk_color = "LOW RISK",      "#2ecc71"

    # Build findings cards
    finding_cards = ""
    for i, f in enumerate(all_findings, 1):
        sev         = f.get("severity", "INFO")
        vuln_type   = f.get("type", "Unknown")
        explanation = VULN_EXPLANATIONS.get(vuln_type, "")
        remediation = REMEDIATION.get(vuln_type, "Review and fix the vulnerability.")
        color       = SEVERITY_COLORS.get(sev, "#888")

        finding_cards += f"""
        <div style="border:1px solid {color}33;border-left:4px solid {color};
                    border-radius:8px;padding:20px;margin-bottom:16px;
                    background:#161b22">
          <div style="display:flex;justify-content:space-between;
                      align-items:center;margin-bottom:12px">
            <h3 style="color:{color};margin:0">#{i} {vuln_type}</h3>
            {severity_badge(sev)}
          </div>
          <table style="width:100%;border-collapse:collapse;font-size:14px">
            <tr>
              <td style="color:#8b949e;padding:4px 0;width:120px">URL</td>
              <td><code style="color:#79c0ff;word-break:break-all">{f.get('url','')}</code></td>
            </tr>
            <tr>
              <td style="color:#8b949e;padding:4px 0">Parameter</td>
              <td><code>{f.get('parameter','')}</code></td>
            </tr>
            <tr>
              <td style="color:#8b949e;padding:4px 0">Method</td>
              <td>{f.get('method','')}</td>
            </tr>
            <tr>
              <td style="color:#8b949e;padding:4px 0">Payload</td>
              <td><code style="color:#ff7b72;word-break:break-all">
                {f.get('payload','')[:100]}</code></td>
            </tr>
            <tr>
              <td style="color:#8b949e;padding:4px 0">Evidence</td>
              <td style="color:#f0883e">{f.get('evidence','')}</td>
            </tr>
          </table>
          <div style="margin-top:12px;padding:12px;background:#0d1117;
                      border-radius:6px">
            <div style="color:#8b949e;font-size:13px;margin-bottom:6px">
              IMPACT</div>
            <div style="font-size:14px">{explanation}</div>
          </div>
          <div style="margin-top:8px;padding:12px;background:#0d1117;
                      border-radius:6px">
            <div style="color:#2ecc71;font-size:13px;margin-bottom:6px">
              REMEDIATION</div>
            <div style="font-size:14px;color:#c9d1d9">{remediation}</div>
          </div>
        </div>"""

    # Pages summary
    pages_rows = ""
    for p in pages[:20]:
        form_count  = len(p.get("forms", []))
        param_count = len(p.get("params", {}))
        pages_rows += f"""<tr>
            <td style="word-break:break-all">
              <a href="{p['url']}" style="color:#79c0ff">{p['url'][:70]}</a>
            </td>
            <td>{p.get('status','')}</td>
            <td>{form_count}</td>
            <td>{param_count}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>webprobe — {target}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Segoe UI',system-ui,sans-serif;
       background:#0d1117;color:#c9d1d9;line-height:1.6}}
  header{{background:linear-gradient(135deg,#0a0a1a,#1a1a2e);
          padding:40px;border-bottom:3px solid {risk_color}}}
  header h1{{color:{risk_color};font-size:2em;font-family:monospace}}
  .risk-badge{{display:inline-block;background:{risk_color};color:white;
               padding:6px 18px;border-radius:6px;font-weight:bold;
               margin-top:12px;font-size:1.1em}}
  main{{max-width:1000px;margin:0 auto;padding:32px 16px}}
  .stats{{display:flex;gap:16px;margin-bottom:24px;flex-wrap:wrap}}
  .stat{{flex:1;min-width:100px;background:#161b22;
         border:1px solid #30363d;border-radius:12px;
         padding:20px;text-align:center}}
  .stat-num{{font-size:2.5em;font-weight:bold;display:block}}
  .card{{background:#161b22;border:1px solid #30363d;
         border-radius:12px;padding:24px;margin-bottom:24px}}
  .card h2{{color:#58a6ff;margin-bottom:16px;font-size:1.2em}}
  table{{width:100%;border-collapse:collapse;font-size:14px}}
  th{{background:#21262d;color:#8b949e;padding:10px 12px;text-align:left}}
  td{{padding:8px 12px;border-bottom:1px solid #21262d}}
  code{{background:#21262d;padding:2px 6px;border-radius:4px;
        font-family:monospace;color:#79c0ff}}
  .badge{{display:inline-block;background:#21262d;color:#c9d1d9;
          padding:3px 10px;border-radius:20px;font-size:12px;margin:3px}}
  footer{{text-align:center;color:#484f58;padding:32px;font-size:13px}}
</style>
</head>
<body>
<header>
  <h1>🕷️ webprobe</h1>
  <p>Web Application Vulnerability Assessment</p>
  <div style="margin-top:12px">
    <span class="badge">🎯 {target}</span>
    <span class="badge">📅 {timestamp}</span>
    <span class="badge">📄 {len(pages)} pages crawled</span>
    <span class="badge">⚠ {len(all_findings)} findings</span>
  </div>
  <div class="risk-badge">Overall Risk: {risk_level}</div>
</header>
<main>
  <div class="stats">
    <div class="stat">
      <span class="stat-num" style="color:#e74c3c">{counts['CRITICAL']}</span>
      <div style="color:#8b949e;font-size:13px">Critical</div>
    </div>
    <div class="stat">
      <span class="stat-num" style="color:#e67e22">{counts['HIGH']}</span>
      <div style="color:#8b949e;font-size:13px">High</div>
    </div>
    <div class="stat">
      <span class="stat-num" style="color:#f1c40f">{counts['MEDIUM']}</span>
      <div style="color:#8b949e;font-size:13px">Medium</div>
    </div>
    <div class="stat">
      <span class="stat-num" style="color:#2ecc71">{counts['LOW']}</span>
      <div style="color:#8b949e;font-size:13px">Low</div>
    </div>
    <div class="stat">
      <span class="stat-num" style="color:#58a6ff">{len(pages)}</span>
      <div style="color:#8b949e;font-size:13px">Pages</div>
    </div>
  </div>

  <div class="card">
    <h2>⚠️ Vulnerability Findings</h2>
    {finding_cards if finding_cards else
     '<p style="color:#2ecc71">✓ No vulnerabilities found</p>'}
  </div>

  <div class="card">
    <h2>🗺️ Crawled Pages</h2>
    <table>
      <thead>
        <tr><th>URL</th><th>Status</th><th>Forms</th><th>Params</th></tr>
      </thead>
      <tbody>
        {pages_rows if pages_rows else
         '<tr><td colspan="4" style="color:#484f58">No pages crawled</td></tr>'}
      </tbody>
    </table>
  </div>
</main>
<footer>
  Generated by webprobe | For authorized security testing only<br>
  <span style="color:#30363d">Phase 3 — Cybersecurity Learning Project</span>
</footer>
</body>
</html>"""

    path = os.path.join(output_dir, f"{target.replace('/', '_')}_webprobe.html")
    with open(path, "w") as f:
        f.write(html)

    print(f"  {Fore.GREEN}[✓]{Style.RESET_ALL} Report saved → {path}")
    return path
