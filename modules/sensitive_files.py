"""
modules/sensitive_files.py - Sensitive file and directory exposure scanner

LESSON: Developers accidentally leave files on web servers
that should NEVER be publicly accessible. This is one of the
most common real-world findings in bug bounty programs.

Common examples found in real pentests:
  /.env              - Contains database passwords, API keys, secret keys
  /.git/config       - Exposes entire source code history
  /config.php        - Database credentials
  /backup.zip        - Full website backup with all credentials
  /phpinfo.php       - Reveals PHP version, server paths, all settings
  /robots.txt        - Lists pages the site wants hidden (ironic)
  /.htpasswd         - Apache password file
  /wp-config.php     - WordPress database credentials
  /adminer.php       - Database admin tool exposed to internet
  /.DS_Store         - Mac metadata file leaking directory structure

LESSON: Why does this happen?
Developers work locally, test things, forget to remove debug files.
Then they deploy to production and those files go live.
A .env file with DB_PASSWORD=supersecret123 is an instant
critical finding worth thousands in bug bounties.

HOW WE DETECT IT:
We request each path and check the HTTP status code.
200 = file exists and is readable = FINDING
403 = file exists but access denied = note it (misconfiguration)
404 = doesn't exist = move on
"""

import requests
from colorama import Fore, Style

# Files and paths to check - curated from real pentest experience
SENSITIVE_PATHS = [
    # Environment and config files
    "/.env",
    "/.env.backup",
    "/.env.local",
    "/.env.production",
    "/config.php",
    "/config.yml",
    "/config.yaml",
    "/configuration.php",
    "/settings.php",
    "/database.yml",
    "/db_config.php",

    # Git and version control
    "/.git/config",
    "/.git/HEAD",
    "/.gitignore",
    "/.svn/entries",
    "/.hg/hgrc",

    # Backup files
    "/backup.zip",
    "/backup.tar.gz",
    "/backup.sql",
    "/db_backup.sql",
    "/website.zip",
    "/dump.sql",
    "/backup/",

    # Admin panels and tools
    "/admin/",
    "/admin/login",
    "/administrator/",
    "/phpmyadmin/",
    "/adminer.php",
    "/dbadmin/",
    "/mysql/",
    "/pma/",

    # PHP info and debug
    "/phpinfo.php",
    "/info.php",
    "/test.php",
    "/debug.php",
    "/status.php",

    # WordPress specific
    "/wp-config.php",
    "/wp-config.php.bak",
    "/wp-login.php",
    "/wp-admin/",
    "/xmlrpc.php",

    # Log files
    "/error.log",
    "/access.log",
    "/debug.log",
    "/app.log",
    "/logs/",

    # Common sensitive files
    "/robots.txt",
    "/.htpasswd",
    "/.htaccess",
    "/web.config",
    "/crossdomain.xml",
    "/sitemap.xml",
    "/.DS_Store",
    "/thumbs.db",

    # API and docs
    "/api/",
    "/swagger.json",
    "/swagger-ui.html",
    "/api-docs/",
    "/v1/",
    "/v2/",

    # Server status
    "/server-status",
    "/server-info",
]

# Content that confirms the file contains sensitive data
SENSITIVE_CONTENT = {
    "/.env":         ["DB_PASSWORD", "SECRET_KEY", "API_KEY", "DATABASE_URL", "AWS_"],
    "/config.php":   ["$db_pass", "password", "mysqli_connect", "PDO"],
    "/.git/config":  ["[core]", "[remote", "repositoryformatversion"],
    "/phpinfo.php":  ["PHP Version", "phpinfo()", "Configuration File"],
    "/wp-config.php":["DB_NAME", "DB_PASSWORD", "AUTH_KEY"],
    "/.htpasswd":    [":$apr1$", ":$2y$", ":{SHA}"],
    "/backup.sql":   ["CREATE TABLE", "INSERT INTO", "DROP TABLE"],
}


def check_sensitive_content(path, response_text):
    """Check if the response actually contains sensitive data."""
    indicators = SENSITIVE_CONTENT.get(path, [])
    found = []
    for indicator in indicators:
        if indicator.lower() in response_text.lower():
            found.append(indicator)
    return found


def run_sensitive_files_scan(base_url):
    """
    Request every path in our list and check what's accessible.
    """
    findings  = []
    session   = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (compatible; webprobe/1.0)"
    })

    # Clean base URL
    base_url = base_url.rstrip("/")

    print(f"  {Fore.CYAN}[*]{Style.RESET_ALL} Checking {len(SENSITIVE_PATHS)} sensitive paths on {base_url}...")

    found_count = 0
    for path in SENSITIVE_PATHS:
        url = base_url + path
        try:
            resp = session.get(url, timeout=6, verify=False, allow_redirects=False)

            if resp.status_code == 200:
                found_count += 1
                # Check if it contains actually sensitive content
                sensitive_indicators = check_sensitive_content(path, resp.text)

                if sensitive_indicators:
                    # Confirmed sensitive data exposed
                    severity = "CRITICAL"
                    print(f"  {Fore.RED}[CRITICAL]{Style.RESET_ALL} {url}")
                    print(f"    ↳ Contains: {', '.join(sensitive_indicators)}")
                else:
                    # File exists but content not confirmed sensitive
                    severity = "MEDIUM"
                    print(f"  {Fore.YELLOW}[MEDIUM]{Style.RESET_ALL} {url} "
                          f"— accessible ({resp.status_code}, {len(resp.text)} bytes)")

                findings.append({
                    "type":      "Sensitive File Exposure",
                    "severity":  severity,
                    "url":       url,
                    "parameter": path,
                    "payload":   "Direct GET request",
                    "evidence":  f"HTTP 200 — {len(resp.text)} bytes"
                                 + (f" — contains: {', '.join(sensitive_indicators)}"
                                    if sensitive_indicators else ""),
                    "method":    "GET"
                })

            elif resp.status_code == 403:
                # Exists but forbidden - still worth noting
                print(f"  {Fore.CYAN}[INFO]{Style.RESET_ALL} {url} — exists but forbidden (403)")
                findings.append({
                    "type":      "Restricted Resource Detected",
                    "severity":  "INFO",
                    "url":       url,
                    "parameter": path,
                    "payload":   "Direct GET request",
                    "evidence":  "HTTP 403 Forbidden — resource exists",
                    "method":    "GET"
                })

        except requests.exceptions.ConnectionError:
            pass
        except Exception:
            pass

    if found_count == 0:
        print(f"  {Fore.GREEN}[✓]{Style.RESET_ALL} No sensitive files exposed")
    else:
        print(f"\n  {Fore.RED}[!!!] {found_count} sensitive file(s) found!{Style.RESET_ALL}")

    return findings
