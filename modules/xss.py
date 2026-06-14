import requests
from urllib.parse import urlparse, urlencode, parse_qs
from colorama import Fore, Style

XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
    "<svg onload=alert('XSS')>",
    "'\"><script>alert('XSS')</script>",
    "<ScRiPt>alert('XSS')</ScRiPt>",
    "<script>alert(String.fromCharCode(88,83,83))</script>",
    "javascript:alert('XSS')",
    "<iframe src=javascript:alert('XSS')>",
    "<body onload=alert('XSS')>",
    "<<SCRIPT>alert('XSS');//<</SCRIPT>",
]

DETECTION_MARKER = "webprobe_xss_test_12345"

def is_reflected(response_text, payload):
    if payload in response_text:
        return True
    if "<script>" in response_text.lower() and DETECTION_MARKER in response_text:
        return True
    return False

def test_url_params_xss(url, session):
    findings = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    if not params:
        return findings
    for param_name in params:
        for payload in XSS_PAYLOADS:
            test_params = dict(params)
            test_params[param_name] = payload
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urlencode(test_params)}"
            try:
                resp = session.get(test_url, timeout=8, verify=False)
                if is_reflected(resp.text, payload):
                    print(f"  {Fore.RED}[!!!] XSS FOUND!{Style.RESET_ALL}")
                    print(f"        URL      : {url}")
                    print(f"        Parameter: {param_name}")
                    print(f"        Payload  : {payload[:60]}")
                    findings.append({
                        "type":      "Cross-Site Scripting (XSS)",
                        "severity":  "HIGH",
                        "url":       url,
                        "parameter": param_name,
                        "payload":   payload,
                        "evidence":  "Payload reflected unencoded in response",
                        "method":    "GET"
                    })
                    break
            except Exception:
                pass
    return findings

def test_form_xss(form, session):
    findings = []
    action = form["action"]
    method = form["method"]
    for payload in XSS_PAYLOADS:
        form_data = {}
        for inp in form["inputs"]:
            name = inp.get("name", "")
            itype = inp.get("type", "text").lower()
            if not name:
                continue
            if itype in ("text", "search", "email", "password", "number", "textarea", ""):
                form_data[name] = payload
            elif itype == "hidden":
                form_data[name] = inp.get("value", "1")
            elif itype == "submit":
                form_data[name] = inp.get("value", "Submit")
        if not form_data:
            continue
        try:
            if method == "post":
                resp = session.post(action, data=form_data, timeout=8, verify=False)
            else:
                resp = session.get(action, params=form_data, timeout=8, verify=False)
            if is_reflected(resp.text, payload):
                print(f"  {Fore.RED}[!!!] XSS IN FORM!{Style.RESET_ALL}")
                print(f"        Form URL : {action}")
                print(f"        Method   : {method.upper()}")
                print(f"        Payload  : {payload[:60]}")
                findings.append({
                    "type":      "Cross-Site Scripting (XSS)",
                    "severity":  "HIGH",
                    "url":       action,
                    "parameter": str(list(form_data.keys())),
                    "payload":   payload,
                    "evidence":  "Payload reflected unencoded in response",
                    "method":    method.upper()
                })
                break
        except Exception:
            pass
    return findings

def run_xss_scan(pages, forms):
    findings = []
    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (compatible; webprobe/1.0)"
    })
    print(f"  {Fore.CYAN}[*]{Style.RESET_ALL} Testing {len(pages)} pages for XSS...")
    for page in pages:
        if page.get("params"):
            findings.extend(test_url_params_xss(page["url"], session))
    print(f"  {Fore.CYAN}[*]{Style.RESET_ALL} Testing {len(forms)} forms for XSS...")
    for form in forms:
        findings.extend(test_form_xss(form, session))
    seen = set()
    unique_findings = []
    for f in findings:
        key = (f["url"], f["method"])
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)
    if not unique_findings:
        print(f"  {Fore.YELLOW}[-]{Style.RESET_ALL} No XSS found")
    else:
        print(f"\n  {Fore.RED}[!!!] {len(unique_findings)} unique XSS vulnerability(s) found!{Style.RESET_ALL}")
    return unique_findings
