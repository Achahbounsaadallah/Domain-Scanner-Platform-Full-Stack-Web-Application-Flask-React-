"""
Collect advanced technical information for domains using multithreading.
Requires: requests, python-whois, dnspython, sqlalchemy, psycopg2, ipwhois, concurrent.futures
"""
import logging
import time
import json
import re
import socket
import requests
from sqlalchemy.orm import sessionmaker, scoped_session
from db import (
    SessionLocal,
    init_db,
    Domain,
    TechInfo,
    db,
    mark_domain_as_processed,
    fetch_domains_from_db,
)
import whois
import dns.resolver
from ipwhois import IPWhois
import random
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from flask import Flask

# ---------- Logging ----------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[logging.FileHandler("tech_info.log", encoding="utf-8"), logging.StreamHandler()],
)
logger = logging.getLogger(__name__)

# ---------- Config ----------
MAX_THREADS = 10         # adjust as you like
RATE_LIMIT_DELAY = 0.5   # gentle pacing between requests
USE_THREADS = False      # set True to enable ThreadPoolExecutor

# Thread-safe SQLAlchemy session (independent of Flask db.session)
session_factory = SessionLocal
Session = scoped_session(session_factory)

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.2 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:89.0) Gecko/20100101 Firefox/89.0",
]

# ---------- Utilities ----------
DOMAIN_REGEX = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$")

def is_valid_domain(name: str) -> bool:
    if not isinstance(name, str):
        return False
    name = name.strip().lower()
    if not name or name in {"domain/url"}:
        return False
    return bool(DOMAIN_REGEX.match(name))

def normalize_domains(raw):
    """
    Normalize whatever we receive into a list of tuples: [(domain_id_or_None, domain_name), ...]
    Accepts:
      - list of tuples (id, name, ...)
      - list of names
      - newline-separated string with names
    """
    normalized = []

    if raw is None:
        return normalized

    # If it's a single string, split on newlines/commas
    if isinstance(raw, str):
        candidates = re.split(r"[\r\n,]+", raw)
        for s in candidates:
            s = s.strip()
            if is_valid_domain(s):
                normalized.append((None, s))
        return normalized

    # If it's a list/iterable
    for item in raw:
        # Already a tuple from DB like (id, domain_name, ...)
        if isinstance(item, tuple):
            if len(item) >= 2:
                domain_id = item[0]
                domain_name = str(item[1]).strip()
            else:
                # tuple of length 1 — treat as name
                domain_id = None
                domain_name = str(item[0]).strip()
        else:
            # Plain string
            domain_id = None
            domain_name = str(item).strip()

        # Protect against strings being iterated char-by-char in upstream code
        if len(domain_name) <= 2 and not is_valid_domain(domain_name):
            # probably a stray character — skip
            continue

        # Sometimes callers pass a block of newline-separated domains in one item
        if ("\n" in domain_name) or ("," in domain_name):
            for s in re.split(r"[\r\n,]+", domain_name):
                s = s.strip()
                if is_valid_domain(s):
                    normalized.append((None, s))
            continue

        if is_valid_domain(domain_name):
            normalized.append((domain_id, domain_name))

    return normalized

# ---------- Analysis functions (unchanged logic) ----------
def get_full_zone_dns(domain, retries=3):
    dns_records = {"A": [], "MX": [], "TXT": [], "NS": [], "CNAME": [], "SOA": []}
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5
    for record_type in dns_records:
        for attempt in range(retries):
            try:
                answers = resolver.resolve(domain, record_type, raise_on_no_answer=False)
                dns_records[record_type] = [str(r) for r in answers]
                break
            except Exception:
                if attempt < retries - 1:
                    time.sleep(2)
    return json.dumps(dns_records) if any(dns_records.values()) else "{}"

def get_hosting_provider(domain, ip, retries=3):
    for attempt in range(retries):
        try:
            w = whois.whois(domain)
            hosting = w.get("org") or w.get("registrar") or "Unknown"
            if hosting and hosting.lower() not in ["markmonitor", "unknown"]:
                return hosting
        except Exception:
            if attempt < retries - 1:
                time.sleep(2)

    try:
        if ip == "Unknown":
            return "Unknown"
        obj = IPWhois(ip)
        result = obj.lookup_rdap()
        hosting = result.get("asn_description", "Unknown").split(",")[0]
        return hosting
    except Exception:
        return "Unknown"

def get_ip_address(domain):
    try:
        resolver = dns.resolver.Resolver()
        answers = resolver.resolve(domain, "A")
        ip = str(answers[0])
        return ip
    except Exception:
        return "Unknown"

def get_ip_geo(ip, retries=3):
    for attempt in range(retries):
        try:
            if ip == "Unknown":
                return "Unknown"
            response = requests.get(
                f"https://ipapi.co/{ip}/json/",
                headers={"User-Agent": random.choice(USER_AGENTS)},
                timeout=10,
            )
            response.raise_for_status()
            data = response.json()
            country = data.get("country_name", "Unknown")
            city = data.get("city", "Unknown")
            return f"{country}/{city}" if country != "Unknown" and city != "Unknown" else "Unknown"
        except Exception:
            if attempt < retries - 1:
                time.sleep(2)
    return "Unknown"

def get_open_ports(domain, retries=2):
    try:
        ip = get_ip_address(domain)
        if ip == "Unknown":
            return "None"
        common_ports = [22, 25, 53, 80, 443]
        open_ports = []
        for port in common_ports:
            for attempt in range(retries):
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1)
                    result = sock.connect_ex((ip, port))
                    sock.close()
                    if result == 0:
                        open_ports.append(str(port))
                        break
                except Exception:
                    if attempt < retries - 1:
                        time.sleep(1)
        return ", ".join(sorted(open_ports)) if open_ports else "None"
    except Exception:
        return "None"

def get_avg_response_ms(domain, retries=3):
    total_time = 0
    successful_attempts = 0
    urls_to_try = [f"https://{domain}", f"http://{domain}"]

    for url in urls_to_try:
        for attempt in range(retries):
            try:
                start_time = time.time()
                response = requests.get(
                    url,
                    headers={"User-Agent": random.choice(USER_AGENTS)},
                    timeout=10,
                    allow_redirects=True,
                    verify=True,
                )
                response.raise_for_status()
                elapsed_ms = int((time.time() - start_time) * 1000)
                total_time += elapsed_ms
                successful_attempts += 1
                logging.debug(f"Response time for {url}: {elapsed_ms}ms")
                break
            except requests.exceptions.SSLError:
                break  # fall back to HTTP
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
                continue
            except Exception as e:
                logging.warning(f"Request failed for {url}: {e}")
                continue
        if successful_attempts > 0:
            break

    return total_time // successful_attempts if successful_attempts > 0 else 0

def analyze_single_domain(domain):
    try:
        logging.info(f"Analyzing {domain}")
        full_zone = get_full_zone_dns(domain)
        ip_address = get_ip_address(domain)
        hosting_provider = get_hosting_provider(domain, ip_address)
        ip_geo = get_ip_geo(ip_address)
        open_ports = get_open_ports(domain)
        avg_response_ms = get_avg_response_ms(domain)
        return {
            "domain": domain,
            "full_zone": full_zone,
            "hosting_provider": hosting_provider,
            "ip_address": ip_address,
            "ip_geo": ip_geo,
            "open_ports": open_ports,
            "avg_response_ms": avg_response_ms,
            "updated_at": datetime.utcnow(),
        }
    except Exception as e:
        logging.error(f"Failed to analyze {domain}: {e}")
        return None

def upsert_tech_info_db(tech_data):
    """Insert or update tech info using a thread-safe Session (no Flask app context needed)."""
    session = Session()
    try:
        domain_name = tech_data["domain"]
        domain = session.query(Domain).filter_by(domain_name=domain_name).first()
        if domain:
            domain_id = domain.domain_id
        else:
            new_domain = Domain(domain_name=domain_name)
            session.add(new_domain)
            session.flush()
            domain_id = new_domain.domain_id

        db_tech = session.query(TechInfo).filter_by(domain_id=domain_id).first()
        if db_tech:
            db_tech.full_zone = tech_data["full_zone"]
            db_tech.hosting_provider = tech_data["hosting_provider"]
            db_tech.ip_address = tech_data["ip_address"]
            db_tech.ip_geo = tech_data["ip_geo"]
            db_tech.open_ports = tech_data["open_ports"]
            db_tech.avg_response_ms = tech_data["avg_response_ms"]
            db_tech.updated_at = datetime.utcnow()
        else:
            db_tech = TechInfo(
                domain_id=domain_id,
                full_zone=tech_data["full_zone"],
                hosting_provider=tech_data["hosting_provider"],
                ip_address=tech_data["ip_address"],
                ip_geo=tech_data["ip_geo"],
                open_ports=tech_data["open_ports"],
                avg_response_ms=tech_data["avg_response_ms"],
                updated_at=datetime.utcnow(),
            )
            session.add(db_tech)

        session.commit()
        logging.debug(f"Saved tech info for {domain_name}")
        return {"domain": domain_name, "domain_id": domain_id, "tech_data": tech_data}
    except Exception as e:
        session.rollback()
        logging.error(f"DB error for {tech_data.get('domain')}: {e}")
        return None
    finally:
        session.close()

def _process_one(app, domain_id, domain_name):
    """Analyze + save + mark processed (with app context when needed)."""
    tech_data = analyze_single_domain(domain_name)
    if not tech_data:
        return None

    result = upsert_tech_info_db(tech_data)
    if result and domain_id:
        # mark_domain_as_processed uses Flask db session -> needs app context
        with app.app_context():
            try:
                mark_domain_as_processed(domain_id)
            except Exception as e:
                logger.warning(f"Could not mark {domain_name} as processed: {e}")
    time.sleep(random.uniform(0.1, RATE_LIMIT_DELAY))
    return result

# ---------- Main ----------
def main(submitted_domains=None):
    """Main function for tech info collection."""
    logging.info("🚀 Starting tech info collection...")

    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://admin:ems123@localhost:5432/domains_scrape"
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    init_db(app)

    try:
        with app.app_context():
            logging.info("📂 Reading domains from database...")
            raw = fetch_domains_from_db(submitted_domains=submitted_domains)
        domains = normalize_domains(raw)
        logging.info(f"🎯 Found {len(domains)} domains to process.")

        if not domains:
            logging.warning("No valid domains to process.")
            return True

        results = []

        if USE_THREADS:
            # Threaded path
            with ThreadPoolExecutor(max_workers=min(MAX_THREADS, len(domains))) as executor:
                future_map = {
                    executor.submit(_process_one, app, domain_id, domain_name): (domain_id, domain_name)
                    for domain_id, domain_name in domains
                }
                for future in as_completed(future_map):
                    domain_id, domain_name = future_map[future]
                    try:
                        res = future.result()
                        if res:
                            results.append(res)
                            logging.info(f"✅ Tech info saved for {domain_name}")
                    except Exception as e:
                        logging.error(f"❌ Worker failed for {domain_name}: {e}")
        else:
            # Sequential path (simpler for debugging)
            for domain_id, domain_name in domains:
                try:
                    res = _process_one(app, domain_id, domain_name)
                    if res:
                        results.append(res)
                        logging.info(f"✅ Tech info saved for {domain_name}")
                except Exception as e:
                    logging.error(f"❌ Worker failed for {domain_name}: {e}")

        success_count = sum(1 for r in results if r)
        logging.info(f"✅ Tech info collection completed. {success_count}/{len(domains)} domains saved.")
        return True

    except Exception as e:
        logging.error(f"Fatal error in tech info main: {str(e)}", exc_info=True)
        return False


if __name__ == "__main__":
    if main():
        exit(0)
    else:
        exit(1)
