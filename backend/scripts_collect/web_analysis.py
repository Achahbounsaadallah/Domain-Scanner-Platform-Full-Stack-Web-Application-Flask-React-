import logging
import time
import requests
import socket
import ssl
from bs4 import BeautifulSoup
import waybackpy
import cloudscraper
from sqlalchemy.orm import scoped_session
from sqlalchemy.exc import OperationalError
from db import SessionLocal, init_db, Domain, WebAnalysis, fetch_domains_from_db
import re
import random
from datetime import datetime, timezone
from flask import Flask
from concurrent.futures import ThreadPoolExecutor, as_completed

# ========================
# CONFIGURATION
# ========================
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109) Gecko/20100101 Firefox/121.0"
]

# Thread-safe session
session_factory = SessionLocal
Session = scoped_session(session_factory)

# Configure logging
logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[logging.FileHandler('web_analysis.log', encoding='utf-8'), logging.StreamHandler()]
)

# ========================
# UTILITY FUNCTIONS
# ========================
def parse_number(value):
    if not value or str(value).strip().lower() in ('n/a', 'na', '-', '', 'null'):
        return 0
    try:
        value = str(value).strip().lower()
        if 'k' in value:
            return int(float(value.replace('k', '')) * 1000)
        elif 'm' in value:
            return int(float(value.replace('m', '')) * 1000000)
        elif 'b' in value:
            return int(float(value.replace('b', '')) * 1000000000)
        else:
            return int(re.sub(r'[^\d]', '', value))
    except Exception:
        return 0

# ========================
# WEB ANALYSIS FUNCTIONS
# ========================
def check_ssl(domain):
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(5)
            s.connect((domain, 443))
            cert = s.getpeercert()
            not_before = datetime.strptime(cert['notBefore'], '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
            not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            return 1 if not_before <= now <= not_after else 0
    except Exception as e:
        logging.debug(f"SSL check failed for {domain}: {e}")
        return 0

def get_ssl_score(domain):
    base_url = "https://api.ssllabs.com/api/v3/analyze"
    params = {"host": domain, "fromCache": "on", "all": "done", "publish": "off"}
    try:
        while True:
            response = requests.get(base_url, params=params, timeout=10)
            if response.status_code != 200:
                return "N/A"
            data = response.json()
            if data['status'] == 'READY' and 'endpoints' in data and data['endpoints']:
                return data['endpoints'][0].get('grade', 'N/A')
            elif data['status'] in ['DNS', 'IN_PROGRESS']:
                time.sleep(5)
            else:
                return "N/A"
    except Exception:
        return "N/A"

def get_detected_tech(domain, retries=2):
    url = f"https://{domain}"
    detected = set()
    headers = {"User-Agent": random.choice(USER_AGENTS)}
    for _ in range(retries):
        try:
            response = requests.get(url, headers=headers, timeout=10)
            html = response.text.lower()
            server = response.headers.get("Server", "").lower()
            powered = response.headers.get("X-Powered-By", "").lower()
            techs = {"nginx":"Nginx","apache":"Apache","cloudflare":"Cloudflare","gws":"Google Web Server","gfe":"Google Frontend","aws":"AWS","wordpress":"WordPress","php":"PHP","asp.net":"ASP.NET"}
            for key, tech in techs.items():
                if key in server or key in powered:
                    detected.add(tech)
            if "wp-content" in html or "wp-includes" in html: detected.add("WordPress")
            if "drupal" in html: detected.add("Drupal")
            if "joomla" in html: detected.add("Joomla")
            if "shopify" in response.url or "cdn.shopify.com" in html: detected.add("Shopify")
            if "squarespace" in response.url: detected.add("Squarespace")
            if "webflow" in html: detected.add("Webflow")
            if "react" in html or "react-dom" in html: detected.add("React")
            if "angular" in html: detected.add("Angular")
            if "vue" in html: detected.add("Vue.js")
            return ", ".join(sorted(detected)) if detected else "None"
        except Exception:
            time.sleep(1)
    return "None"

def count_redirects(domain):
    try:
        response = requests.get(f"http://{domain}", allow_redirects=True, timeout=10)
        return len(response.history)
    except Exception:
        return 0

def get_ip_address(domain):
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return "0.0.0.0"

def get_seo_status(domain):
    try:
        import dns.resolver
        ip = get_ip_address(domain)
        reversed_ip = ".".join(reversed(ip.split(".")))
        query = f"{reversed_ip}.zen.spamhaus.org"
        dns.resolver.resolve(query, "A")
        return "Blacklisted"
    except:
        pass
    try:
        response = requests.get(f"https://{domain}", timeout=10)
        soup = BeautifulSoup(response.text, 'html.parser')
        noindex = soup.find('meta', attrs={'name':'robots','content':re.compile('noindex', re.IGNORECASE)})
        return "Non-indexed" if noindex else "Indexed"
    except:
        return "Non-indexed"

def get_archive_snapshots(domain):
    try:
        cdx = waybackpy.WaybackMachineCDXServerAPI(domain, user_agent=random.choice(USER_AGENTS))
        snapshots = cdx.snapshots()
        return cdx.newest().archive_url if snapshots else "None"
    except:
        return "None"

def get_pages_indexed_google(domain, retries=2):
    url = f"https://www.google.com/search?q=site:{domain}"
    headers = {"User-Agent": random.choice(USER_AGENTS)}
    for _ in range(retries):
        try:
            scraper = cloudscraper.create_scraper()
            response = scraper.get(url, headers=headers, timeout=10)
            soup = BeautifulSoup(response.text, 'html.parser')
            stats = soup.find("div", {"id": "result-stats"})
            if stats:
                match = re.search(r'[\d,]+', stats.get_text())
                if match:
                    return parse_number(match.group())
            time.sleep(1)
        except:
            time.sleep(1)
    return 0

def get_traffic_est_and_geo(domain):
    url = f"https://www.similarweb.com/website/{domain}/"
    headers = {"User-Agent": random.choice(USER_AGENTS)}
    try:
        scraper = cloudscraper.create_scraper()
        response = scraper.get(url, headers=headers, timeout=10)
        soup = BeautifulSoup(response.text, 'html.parser')
        visits_elem = soup.find("p", class_=re.compile(r"engagement-list__item-value.*"))
        monthly_visits = parse_number(visits_elem.get_text(strip=True)) if visits_elem else 0
        geo_list = []
        countries = soup.find_all("div", class_=re.compile(r"wa-traffic-sources__country-item.*"))
        for country in countries[:3]:
            name_elem = country.find("span", class_=re.compile(r"wa-traffic-sources__country-name.*"))
            pct_elem = country.find("span", class_=re.compile(r"wa-traffic-sources__country-value.*"))
            geo_list.append(f"{name_elem.get_text(strip=True) if name_elem else 'Unknown'}: {pct_elem.get_text(strip=True) if pct_elem else '0%'}")
        return monthly_visits, ", ".join(geo_list) if geo_list else "Unknown"
    except:
        return 0, "Unknown"

# ========================
# DATABASE FUNCTIONS
# ========================
def analyze_single_domain(domain):
    traffic_est, traffic_geo = get_traffic_est_and_geo(domain)
    return {
        "domain": domain,
        "detected_tech": get_detected_tech(domain),
        "ssl_active": check_ssl(domain),
        "ssl_score": get_ssl_score(domain),
        "redirects": count_redirects(domain),
        "seo_status": get_seo_status(domain),
        "archive_snapshots": get_archive_snapshots(domain),
        "pages_indexed": get_pages_indexed_google(domain),
        "traffic_est": traffic_est,
        "traffic_geo": traffic_geo,
        "updated_at": datetime.now(timezone.utc)
    }

def upsert_web_analysis(data):
    if not data:
        return None
    session = Session()
    try:
        domain_name = data["domain"]
        domain = session.query(Domain).filter_by(domain_name=domain_name).first()
        if domain:
            domain_id = domain.domain_id
        else:
            new_domain = Domain(domain_name=domain_name)
            session.add(new_domain)
            session.flush()
            domain_id = new_domain.domain_id
        web = session.query(WebAnalysis).filter_by(domain_id=domain_id).first()
        if web:
            for key in data:
                if hasattr(web, key):
                    setattr(web, key, data[key])
        else:
            web = WebAnalysis(domain_id=domain_id, **{k: data[k] for k in data if k != "domain"})
            session.add(web)
        session.commit()
        return {"domain": domain_name, "domain_id": domain_id, "data": data}
    except Exception as e:
        session.rollback()
        logging.error(f"DB error for {domain_name}: {e}")
        return None
    finally:
        session.close()
        Session.remove()

# ========================
# PARALLEL PROCESSING
# ========================
def process_domains_parallel(domains, max_workers=5):
    results = []
    def worker(domain_name):
        try:
            analysis_data = analyze_single_domain(domain_name)
            success = upsert_web_analysis(analysis_data)
            logging.info(f"✅ Web analysis saved for {domain_name}")
            return (domain_name, success)
        except Exception as e:
            logging.error(f"❌ Worker failed for {domain_name}: {e}")
            return (domain_name, False)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_domain = {executor.submit(worker, d): d for d in domains}
        for future in as_completed(future_to_domain):
            results.append(future.result())
    return results

# ========================
# MAIN FUNCTION
# ========================
def main(submitted_domains=None):
    logging.info("🚀 Starting web analysis...")
    app = Flask(__name__)
    app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://admin:ems123@localhost:5432/domains_scrape'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    init_db(app)

    try:
        with app.app_context():
            logging.info("📂 Reading domains from database...")
            domains = fetch_domains_from_db(submitted_domains=submitted_domains)
            logging.info(f"🎯 Found {len(domains)} domains to analyze.")
            results = process_domains_parallel(domains, max_workers=5)
            success_count = sum(1 for _, success in results if success)
            logging.info(f"✅ Web analysis completed. {success_count}/{len(results)} domains saved.")
            return True
    except Exception as e:
        logging.error(f"Fatal error in web analysis main: {str(e)}", exc_info=True)
        return False

if __name__ == "__main__":
    exit(0 if main() else 1)
