"""
Collect real WHOIS data for the domains table and store in the database.
Uses python-whois, handles errors, and supports multithreading.
"""
import logging
import time
import whois
import random
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys
import os
from flask import Flask
from threading import Lock

# Permet d'importer db depuis le dossier parent 'scripts_collect'
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from scripts_collect.db import db, init_db, Domain,mark_domain_as_processed, fetch_domains_from_db

# ========================
# CONFIGURATION
# ========================
MAX_THREADS = 5  # Gentle to avoid WHOIS rate limiting
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109) Gecko/20100101 Firefox/121.0"
]

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs_domains.txt', encoding='utf-8'),
        logging.StreamHandler()
    ]
)

# Pour thread-safe db.session, on utilisera un Lock lors des opérations en base
db_lock = Lock()

# ========================
# REAL WHOIS DATA COLLECTION
# ========================

def get_whois_data(domain, retries=3):
    """Fetch real WHOIS data using python-whois."""
    headers = {"User-Agent": random.choice(USER_AGENTS)}
    for attempt in range(retries):
        try:
            logging.info(f"🔍 Fetching WHOIS for {domain} (attempt {attempt + 1})")
            w = whois.whois(domain)
            logging.debug(f"Raw WHOIS for {domain}: {w}")

            creation = w.creation_date
            if isinstance(creation, list):
                creation = creation[0] if creation else None
            if isinstance(creation, datetime) and creation.tzinfo:
                creation = creation.replace(tzinfo=None)

            expiration = w.expiration_date
            if isinstance(expiration, list):
                expiration = expiration[0] if expiration else None
            if isinstance(expiration, datetime) and expiration.tzinfo:
                expiration = expiration.replace(tzinfo=None)

            # Registrant name extraction
            registrant = (
                w.get('org') or
                w.get('registrant_name') or
                w.get('name') or
                w.get('registrant') or
                (w.get('contacts', {}).get('registrant', {}).get('name') if isinstance(w.get('contacts'), dict) else None)
            )
            if isinstance(registrant, list):
                registrant = registrant[0] if registrant else None
            registrant = str(registrant).strip() if registrant else None

            # WHOIS status (Public / Privé)
            redacted_terms = ["REDACTED FOR PRIVACY", "REDACTED", "PRIVACY", "NOT DISCLOSED"]
            whois_status = "Public"
            if not registrant or any(term in (registrant or "").upper() for term in redacted_terms):
                whois_status = "Privé"

            # ICANN status parsing
            status = w.status if isinstance(w.status, (list, tuple)) else [w.status] if w.status else []
            status_codes = [s.lower().split()[0] for s in status if s]
            icann_status = "Actif"
            pending_codes = ["pendingtransfer", "pendingcreate", "pendingrenew", "pendingupdate", "pendingdelete"]
            dispute_codes = ["clienthold", "serverhold", "redemptionperiod", "pendingrestore", "inactive"]
            if any(code in status_codes for code in pending_codes):
                icann_status = "En attente"
            elif any(code in status_codes for code in dispute_codes):
                icann_status = "En litige"

            # DNS servers
            dns_servers = w.name_servers
            if isinstance(dns_servers, str):
                dns_servers = [dns_servers]
            dns = ", ".join(sorted(set(str(ns).lower().strip() for ns in dns_servers))) if dns_servers else None

            # Age calculation
            age = None
            if creation:
                now = datetime.now(timezone.utc).replace(tzinfo=None)
                age = int((now - creation).days / 365.25)

            return {
                "creation_date": creation,
                "domain_age_years": age,
                "registrar": str(w.registrar)[:255] if w.registrar else None,
                "registrant_name": registrant[:255] if registrant else None,
                "whois_status": whois_status,
                "current_dns": dns,
                "expiration_date": expiration,
                "icann_status": icann_status,
                "updated_at": datetime.now(timezone.utc)
            }
        except Exception as e:
            logging.warning(f"WHOIS failed for {domain}: {e}")
            if attempt < retries - 1:
                time.sleep(3)
    return None

# ========================
# DATABASE OPERATIONS
# ========================

def upsert_domain(data):
    """Insert or update domain in database (thread-safe)."""
    if not data:
        return None

    # On utilise le lock pour la sécurité thread
    with db_lock:
        session = db.session
        try:
            domain_name = data["domain"]
            domain = session.query(Domain).filter_by(domain_name=domain_name).first()

            if domain:
                # Mise à jour
                domain.creation_date = data["creation_date"]
                domain.domain_age_years = data["domain_age_years"]
                domain.registrar = data["registrar"]
                domain.registrant_name = data["registrant_name"]
                domain.whois_status = data["whois_status"]
                domain.current_dns = data["current_dns"]
                domain.expiration_date = data["expiration_date"]
                domain.icann_status = data["icann_status"]
                domain.updated_at = datetime.now(timezone.utc)
            else:
                # Création
                domain = Domain(
                    domain_name=domain_name,
                    creation_date=data["creation_date"],
                    domain_age_years=data["domain_age_years"],
                    registrar=data["registrar"],
                    registrant_name=data["registrant_name"],
                    whois_status=data["whois_status"],
                    current_dns=data["current_dns"],
                    expiration_date=data["expiration_date"],
                    icann_status=data["icann_status"],
                    updated_at=datetime.now(timezone.utc)
                )
                session.add(domain)

            session.commit()
            logging.info(f"✅ Saved WHOIS for {domain_name}")
            return {"domain": domain_name, "data": data, "domain_id": domain.domain_id}
        except Exception as e:
            session.rollback()
            logging.error(f"❌ DB error for {data.get('domain', 'unknown')}: {e}")
            return None


# ========================
# MAIN FUNCTION
# ========================

def main(submitted_domains=None):
    """Main function for WHOIS collection with Flask context in threads."""
    from flask import Flask
    from concurrent.futures import ThreadPoolExecutor, as_completed
    import random, time, logging
    from datetime import datetime, timezone

    app = Flask(__name__)
    app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://admin:ems123@localhost:5432/domains_scrape'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    init_db(app)

    logging.info("📂 Reading domains to analyze...")
    with app.app_context():
        domains = fetch_domains_from_db(submitted_domains=submitted_domains)
    logging.info(f"🎯 Found {len(domains)} domains to analyze.")

    results = []

    def worker(domain):
        """Fetch WHOIS and save domain inside Flask app context (thread-safe)."""
        with app.app_context():
            whois_data = get_whois_data(domain) or {
                "creation_date": None,
                "domain_age_years": None,
                "registrar": None,
                "registrant_name": None,
                "whois_status": "Privé",
                "current_dns": None,
                "expiration_date": None,
                "icann_status": "Actif",
                "updated_at": datetime.now(timezone.utc)
            }
            whois_data["domain"] = domain
            return upsert_domain(whois_data)

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        future_to_domain = {executor.submit(worker, d): d for d in domains}

        for future in as_completed(future_to_domain):
            domain = future_to_domain[future]
            try:
                result = future.result(timeout=180)
                if result:
                    results.append(result)
                time.sleep(random.uniform(2.0, 4.0))
            except Exception as e:
                logging.error(f"💀 Task failed for {domain}: {e}")

    logging.info(f"✅ WHOIS collection completed! Saved {len(results)} domains.")
    return True


if __name__ == "__main__":
    success = main()
    if success:
        exit(0)
    else:
        exit(1)
