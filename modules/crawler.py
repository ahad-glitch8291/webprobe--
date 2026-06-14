"""
modules/crawler.py - Web crawler to discover attack surface

LESSON: Before testing a website for vulnerabilities you need to
map it completely. Every page, every form, every input field is
a potential entry point. This is called "spidering" or "crawling."

A form with an input box = something gets sent to the database
= potential SQL injection target.

A URL with ?id=1 = parameter in the URL
= potential SQL injection or XSS target.

BeautifulSoup is a Python library that parses HTML.
Think of it like reading a web page and extracting all the
interesting parts automatically.
"""

import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse
from colorama import Fore, Style

# Ignore these file types - not useful for testing
IGNORE_EXTENSIONS = {'.jpg','.jpeg','.png','.gif','.css','.js',
                     '.ico','.svg','.woff','.woff2','.ttf','.pdf'}

def get_headers():
    return {
        "User-Agent": "Mozilla/5.0 (compatible; webprobe/1.0)",
        "Accept": "text/html,application/xhtml+xml"
    }

def is_valid_url(url, base_domain):
    """Only follow links that stay on the same domain."""
    try:
        parsed = urlparse(url)
        base = urlparse(base_domain)
        # Must be same domain and not a file we want to ignore
        ext = "." + url.split(".")[-1].lower() if "." in url.split("/")[-1] else ""
        return (parsed.netloc == base.netloc or parsed.netloc == "") \
               and ext not in IGNORE_EXTENSIONS
    except Exception:
        return False

def extract_forms(soup, page_url):
    """
    Extract all HTML forms from a page.

    LESSON: HTML forms are how websites collect user input.
    <form action="/login" method="POST">
      <input name="username">
      <input name="password">
    </form>

    Every form input is a place where we can inject payloads.
    The 'action' tells us where the data gets sent.
    The 'method' tells us if it's GET or POST.
    """
    forms = []
    for form in soup.find_all("form"):
        form_data = {
            "action": urljoin(page_url, form.get("action", "")),
            "method": form.get("method", "get").lower(),
            "inputs": []
        }
        for inp in form.find_all(["input", "textarea", "select"]):
            form_data["inputs"].append({
                "name":  inp.get("name", ""),
                "type":  inp.get("type", "text"),
                "value": inp.get("value", "")
            })
        if form_data["inputs"]:
            forms.append(form_data)
    return forms

def extract_links(soup, page_url, base_url):
    """Extract all links from a page that stay on the same domain."""
    links = set()
    for tag in soup.find_all("a", href=True):
        href = tag["href"]
        full_url = urljoin(page_url, href)
        if is_valid_url(full_url, base_url):
            # Remove fragments (#section) - same page
            full_url = full_url.split("#")[0]
            if full_url:
                links.add(full_url)
    return links

def extract_params(url):
    """
    Extract URL parameters.
    Example: /search?q=hello&page=1
    Returns: ['q', 'page']

    LESSON: URL parameters are sent to the server and often
    used in database queries. ?id=1 might mean
    SELECT * FROM products WHERE id=1
    If we change it to ?id=1' we can test for SQL injection.
    """
    parsed = urlparse(url)
    if parsed.query:
        params = {}
        for part in parsed.query.split("&"):
            if "=" in part:
                k, v = part.split("=", 1)
                params[k] = v
        return params
    return {}

def crawl(base_url, max_pages=30):
    """
    Crawl a website and return all discovered pages, forms, and parameters.
    max_pages limits how deep we go - prevents infinite crawling.
    """
    visited   = set()
    to_visit  = {base_url}
    pages     = []
    all_forms = []

    print(f"  {Fore.CYAN}[*]{Style.RESET_ALL} Crawling {base_url} (max {max_pages} pages)...")

    session = requests.Session()
    session.headers.update(get_headers())

    while to_visit and len(visited) < max_pages:
        url = to_visit.pop()
        if url in visited:
            continue

        try:
            resp = session.get(url, timeout=8, verify=False)
            visited.add(url)

            if "text/html" not in resp.headers.get("Content-Type",""):
                continue

            soup  = BeautifulSoup(resp.text, "html.parser")
            forms = extract_forms(soup, url)
            links = extract_links(soup, url, base_url)
            params = extract_params(url)

            page_data = {
                "url":    url,
                "status": resp.status_code,
                "forms":  forms,
                "params": params,
                "links":  list(links)
            }
            pages.append(page_data)

            if forms:
                all_forms.extend(forms)
                print(f"  {Fore.GREEN}[+]{Style.RESET_ALL} {url} "
                      f"— {Fore.YELLOW}{len(forms)} form(s){Style.RESET_ALL}")
            elif params:
                print(f"  {Fore.GREEN}[+]{Style.RESET_ALL} {url} "
                      f"— params: {Fore.YELLOW}{list(params.keys())}{Style.RESET_ALL}")
            else:
                print(f"  {Fore.WHITE}[~]{Style.RESET_ALL} {url}")

            # Add new links to visit
            to_visit.update(links - visited)

        except requests.exceptions.ConnectionError:
            print(f"  {Fore.RED}[-]{Style.RESET_ALL} Could not connect to {url}")
        except requests.exceptions.Timeout:
            print(f"  {Fore.YELLOW}[!]{Style.RESET_ALL} Timeout: {url}")
        except Exception as e:
            print(f"  {Fore.YELLOW}[!]{Style.RESET_ALL} Error on {url}: {str(e)[:50]}")

    print(f"\n  {Fore.GREEN}[✓]{Style.RESET_ALL} Crawled {len(visited)} pages, "
          f"found {len(all_forms)} forms")
    return pages, all_forms
