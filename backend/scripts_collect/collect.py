import time
import logging
from collect_domains import main as collect_whois
from email_analysis import main as collect_email
from web_analysis import main as collect_web
from tech_info import main as collect_tech
from dapa2 import main as collect_reputation
from scripts_collect.db import db, init_db, Domain
from flask import Flask

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('collect.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)

def main(submitted_domains=None):
    if submitted_domains:
        logging.info(f"🚀 Starting data collection for {len(submitted_domains)} submitted domain(s)...")
    else:
        logging.info("🚀 Starting full data collection for all domains...")

    # Initialize database (shared across scripts)
    app = Flask(__name__)
    app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://admin:ems123@localhost:5432/domains_scrape'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    with app.app_context():
        init_db(app)

    # WHOIS collection
    logging.info("📌 Starting WHOIS data collection...")
    collect_whois(submitted_domains=submitted_domains)
    time.sleep(1)

    # Email analysis
    logging.info("📧 Starting email analysis...")
    collect_email(submitted_domains=submitted_domains)
    time.sleep(1)

    # Web analysis
    logging.info("🌐 Starting web analysis...")
    collect_web(submitted_domains=submitted_domains)
    time.sleep(1)

    # Tech info collection
    logging.info("🛠️ Starting tech info collection...")
    collect_tech(submitted_domains=submitted_domains)
    time.sleep(1)

    # Reputation & risk
    logging.info("🔒 Starting reputation and risk analysis...")
    collect_reputation(submitted_domains=submitted_domains)

    logging.info("✅ All data collection completed! Check the database for results.")

if __name__ == "__main__":
    main()
