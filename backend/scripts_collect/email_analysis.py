"""
Collect email analysis data for the email_analysis table and store in the domains_scrape database.
Supports multiple records per domain with updated_at.
Requires: dnspython, requests, beautifulsoup4, sqlalchemy, psycopg2-binary
"""
import dns.resolver
import logging
import time
import socket
import smtplib
from flask import Flask
from concurrent.futures import ThreadPoolExecutor, as_completed
import random

from db import db, init_db, EmailAnalysis, Domain, mark_domain_as_processed, fetch_domains_from_db

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('email_analysis.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)

# Configure DNS resolver
resolver = dns.resolver.Resolver()
resolver.nameservers = ['8.8.8.8', '1.1.1.1']
resolver.timeout = 5
resolver.lifetime = 5

# --- DNS / Email checks --- #

def get_mx_records(domain):
    try:
        mx_records = resolver.resolve(domain, 'MX')
        return "; ".join(sorted([str(r.exchange).rstrip('.') for r in mx_records])) or "None"
    except Exception as e:
        logging.warning(f"MX lookup failed for {domain}: {str(e)}")
        return "None"

def get_spf_record(domain):
    try:
        txt_records = resolver.resolve(domain, 'TXT')
        for record in txt_records:
            spf = ''.join(part.decode() if isinstance(part, bytes) else part for part in record.strings)
            if spf.startswith('v=spf1'):
                return spf
        return "None"
    except Exception as e:
        logging.warning(f"SPF lookup failed for {domain}: {str(e)}")
        return "None"

def get_dkim_record(domain, selectors=None):
    if selectors is None:
        selectors = ['default', 'google', 'selector1', 'selector2', '20210112', 'facebook', 'google2048']
    for selector in selectors:
        try:
            dkim_query = f"{selector}._domainkey.{domain}"
            records = resolver.resolve(dkim_query, 'TXT')
            if records:
                return f"{selector} => " + ''.join([s.decode() if isinstance(s, bytes) else s for s in records[0].strings])
        except dns.resolver.NXDOMAIN:
            continue
        except Exception as e:
            logging.debug(f"DKIM lookup failed for {dkim_query}: {str(e)}")
    return "None"

def get_dmarc_record(domain):
    try:
        dmarc_query = f"_dmarc.{domain}"
        records = resolver.resolve(dmarc_query, 'TXT')
        if records:
            return ''.join([s.decode() if isinstance(s, bytes) else s for s in records[0].strings]).strip('"')
        return "None"
    except Exception as e:
        logging.warning(f"DMARC lookup failed for {domain}: {str(e)}")
        return "None"

def is_smtp_open(mx_record):
    if not mx_record or mx_record == "None":
        return 0
    try:
        host = mx_record.split(";")[0].strip()
        server = smtplib.SMTP(host, 25, timeout=5)
        server.ehlo()
        server.quit()
        return 1
    except Exception as e:
        logging.debug(f"SMTP check failed for {host}: {str(e)}")
        return 0

def check_dnsbl(domain):
    try:
        mx_records = resolver.resolve(domain, 'MX')
        mx_host = str(mx_records[0].exchange).rstrip('.')
        ip = socket.gethostbyname(mx_host)
        reversed_ip = '.'.join(reversed(ip.split('.')))
        blacklists = ["zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org", "dnsbl.sorbs.net"]
        listed = []
        for bl in blacklists:
            query = f"{reversed_ip}.{bl}"
            try:
                resolver.resolve(query, 'A')
                listed.append(bl)
            except dns.resolver.NXDOMAIN:
                continue
            except Exception as e:
                logging.debug(f"DNSBL check error for {query}: {str(e)}")
        return ", ".join(listed) if listed else "Clean"
    except Exception as e:
        logging.warning(f"DNSBL check failed for {domain}: {str(e)}")
        return "Unknown"

def compute_deliverability(mx, spf, dkim, dmarc, blacklist):
    if blacklist not in ("Clean", "Unknown"):
        return "Poor"
    score = 0
    if mx != "None": score += 25
    if spf != "None": score += 25
    if dkim != "None": score += 25
    if dmarc != "None": score += 25
    return "Good" if score >= 75 else "Average" if score >= 50 else "Poor"

def analyze_domain(domain_name):
    logging.info(f"Starting analysis for {domain_name}")
    start_time = time.time()

    mx = get_mx_records(domain_name)
    spf = get_spf_record(domain_name)
    dkim = get_dkim_record(domain_name)
    dmarc = get_dmarc_record(domain_name)
    smtp = is_smtp_open(mx)
    blacklist = check_dnsbl(domain_name)
    deliverability = compute_deliverability(mx, spf, dkim, dmarc, blacklist)

    elapsed = time.time() - start_time
    logging.info(f"Completed analysis for {domain_name} in {elapsed:.2f}s")

    return {
        "domain": domain_name,
        "mx_records": mx,
        "spf_record": spf,
        "dkim_record": dkim,
        "dmarc_record": dmarc,
        "smtp_open": smtp,
        "email_blacklist": blacklist,
        "deliverability": deliverability
    }

def save_email_analysis(domain_id, analysis):
    session = db.session
    try:
        email_record = EmailAnalysis(
            domain_id=domain_id,
            mx_records=analysis.get("mx_records"),
            spf_record=analysis.get("spf_record"),
            dkim_record=analysis.get("dkim_record"),
            dmarc_record=analysis.get("dmarc_record"),
            smtp_open=analysis.get("smtp_open"),
            email_blacklist=analysis.get("email_blacklist"),
            send_history=analysis.get("send_history"),
            deliverability=analysis.get("deliverability")
        )
        session.add(email_record)
        session.commit()
        return True
    except Exception as e:
        session.rollback()
        logging.error(f"Failed to save email analysis for domain_id={domain_id}: {e}")
        return False

# --- Parallel processing --- #
def process_domains_parallel(app, domains, max_workers=6):
    """Process a list of domain names in parallel."""

    def worker(domain_name):
        try:
            analysis = analyze_domain(domain_name)
            with app.app_context():
                # Get or create domain
                domain = db.session.query(Domain).filter_by(domain_name=domain_name).first()
                if not domain:
                    domain = Domain(domain_name=domain_name)
                    db.session.add(domain)
                    db.session.commit()
                success = save_email_analysis(domain.domain_id, analysis)
                if success:
                    mark_domain_as_processed(domain.domain_id)
            return domain_name, success
        except Exception as e:
            logging.error(f"❌ Worker failed for {domain_name}: {str(e)}", exc_info=True)
            return domain_name, False

    results = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_domain = {executor.submit(worker, d): d for d in domains}
        for future in as_completed(future_to_domain):
            results.append(future.result())
            time.sleep(random.uniform(0.5, 1.5))
    return results

# --- Main --- #
def main(submitted_domains=None):
    logging.info("📧 Starting email analysis...")
    app = Flask(__name__)
    app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://admin:ems123@localhost:5432/domains_scrape'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

    init_db(app)

    try:
        with app.app_context():
            logging.info("📂 Reading domains from database...")
            domains = fetch_domains_from_db(submitted_domains=submitted_domains)  # list of names
            logging.info(f"🎯 Found {len(domains)} domains to process.")
            results = process_domains_parallel(app, domains, max_workers=6)

            success_count = sum(1 for _, success in results if success)
            logging.info(f"✅ Email analysis completed. {success_count}/{len(results)} domains saved.")
            return True
    except Exception as e:
        logging.error(f"Fatal error in email analysis main: {str(e)}", exc_info=True)
        return False

if __name__ == "__main__":
    if main():
        exit(0)
    else:
        exit(1)
