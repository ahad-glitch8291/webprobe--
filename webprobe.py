#!/usr/bin/env python3
"""
webprobe.py - Web Application Vulnerability Scanner
Phase 3 | Cybersecurity Learning Project

Usage:
    python3 webprobe.py -u http://testphp.vulnweb.com
    python3 webprobe.py -u http://testphp.vulnweb.com --skip-xss
    python3 webprobe.py -u http://testphp.vulnweb.com --max-pages 50
"""

import argparse
import json
import os
import warnings
import urllib3
from datetime import datetime
from colorama import Fore, Style, init

# Suppress SSL warnings - we test HTTP sites intentionally
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings("ignore")
init(autoreset=True)

from modules.crawler        import crawl
from modules.sqli           import run_sqli_scan
from modules.xss            import run_xss_scan
from modules.sensitive_files import run_sensitive_files_scan
from modules.reporter       import generate_report

BANNER = f"""
{Fore.MAGENTA}
 ██╗    ██╗███████╗██████╗ ██████╗ ██████╗  ██████╗ ██████╗ ███████╗
 ██║    ██║██╔════╝██╔══██╗██╔══██╗██╔══██╗██╔═══██╗██╔══██╗██╔════╝
 ██║ █╗ ██║█████╗  ██████╔╝██████╔╝██████╔╝██║   ██║██████╔╝█████╗
 ██║███╗██║██╔══╝  ██╔══██╗██╔═══╝ ██╔══██╗██║   ██║██╔══██╗██╔══╝
 ╚███╔███╔╝███████╗██████╔╝██║     ██║  ██║╚██████╔╝██████╔╝███████╗
  ╚══╝╚══╝ ╚══════╝╚═════╝ ╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚══════╝
{Style.RESET_ALL}
  {Fore.YELLOW}Web Application Vulnerability Scanner{Style.RESET_ALL}  |  {Fore.RED}Authorized use only{Style.RESET_ALL}
"""


def print_section(title, color=Fore.MAGENTA):
    print(f"\n{color}{'─'*60}")
    print(f"  {Fore.WHITE}{title}")
    print(f"{color}{'─'*60}{Style.RESET_ALL}")


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="webprobe — Web Application Vulnerability Scanner"
    )
    parser.add_argument("-u", "--url",        required=True,
                        help="Target URL (e.g. http://testphp.vulnweb.com)")
    parser.add_argument("--max-pages",        default=30, type=int,
                        help="Max pages to crawl (default: 30)")
    parser.add_argument("--skip-sqli",        action="store_true",
                        help="Skip SQL injection testing")
    parser.add_argument("--skip-xss",         action="store_true",
                        help="Skip XSS testing")
    parser.add_argument("--skip-files",       action="store_true",
                        help="Skip sensitive file scanning")
    parser.add_argument("-o", "--output",     default="reports",
                        help="Output directory for reports")
    args = parser.parse_args()

    # Clean target URL
    target = args.url.rstrip("/")
    if not target.startswith("http"):
        target = "http://" + target

    print(f"  {Fore.GREEN}[*]{Style.RESET_ALL} Target    : {Fore.WHITE}{target}")
    print(f"  {Fore.GREEN}[*]{Style.RESET_ALL} Max pages : {args.max_pages}")
    print(f"  {Fore.GREEN}[*]{Style.RESET_ALL} Started   : "
          f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    all_findings = []
    results = {
        "target":    target,
        "timestamp": datetime.now().isoformat(),
        "pages":     [],
        "findings":  []
    }

    # ── Step 1: Crawl ───────────────────────────────────────────────────────────
    print_section("Step 1 — Crawling Website")
    pages, forms = crawl(target, max_pages=args.max_pages)
    results["pages"] = pages

    if not pages:
        print(f"  {Fore.RED}[!] Could not crawl target. Check the URL.{Style.RESET_ALL}")
        return

    print(f"\n  {Fore.GREEN}[✓]{Style.RESET_ALL} Found {len(pages)} pages "
          f"and {len(forms)} forms to test")

    # ── Step 2: SQL Injection ───────────────────────────────────────────────────
    if not args.skip_sqli:
        print_section("Step 2 — SQL Injection Testing")
        sqli_findings = run_sqli_scan(pages, forms)
        all_findings.extend(sqli_findings)
    else:
        print(f"\n  {Fore.YELLOW}[i] Skipping SQL injection tests{Style.RESET_ALL}")

    # ── Step 3: XSS ────────────────────────────────────────────────────────────
    if not args.skip_xss:
        print_section("Step 3 — XSS Testing")
        xss_findings = run_xss_scan(pages, forms)
        all_findings.extend(xss_findings)
    else:
        print(f"\n  {Fore.YELLOW}[i] Skipping XSS tests{Style.RESET_ALL}")

    # ── Step 4: Sensitive Files ─────────────────────────────────────────────────
    if not args.skip_files:
        print_section("Step 4 — Sensitive File Exposure")
        file_findings = run_sensitive_files_scan(target)
        all_findings.extend(file_findings)
    else:
        print(f"\n  {Fore.YELLOW}[i] Skipping sensitive file scan{Style.RESET_ALL}")

    # ── Step 5: Report ──────────────────────────────────────────────────────────
    print_section("Step 5 — Generating Report")
    results["findings"] = all_findings
    os.makedirs(args.output, exist_ok=True)

    # Save JSON
    domain = target.replace("http://","").replace("https://","").split("/")[0]
    json_path = os.path.join(args.output, f"{domain}_webprobe.json")
    with open(json_path, "w") as f:
        json.dump(results, f, indent=2, default=str)

    report_path = generate_report(domain, results, args.output)

    # ── Summary ─────────────────────────────────────────────────────────────────
    critical = sum(1 for f in all_findings if f.get("severity") == "CRITICAL")
    high     = sum(1 for f in all_findings if f.get("severity") == "HIGH")
    medium   = sum(1 for f in all_findings if f.get("severity") == "MEDIUM")

    print(f"\n{Fore.MAGENTA}{'═'*60}{Style.RESET_ALL}")
    print(f"  {Fore.GREEN}[✓] Scan complete!")
    print(f"      Pages crawled : {len(pages)}")
    print(f"      Forms found   : {len(forms)}")
    print(f"      {Fore.RED}Critical      : {critical}")
    print(f"      {Fore.YELLOW}High          : {high}")
    print(f"      {Fore.CYAN}Medium        : {medium}")
    print(f"      {Fore.WHITE}Total findings: {len(all_findings)}")
    print(f"      HTML report   : {report_path}")
    print(f"{Fore.MAGENTA}{'═'*60}{Style.RESET_ALL}\n")


if __name__ == "__main__":
    main()
