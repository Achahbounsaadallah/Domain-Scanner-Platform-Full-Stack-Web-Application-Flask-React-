import time
import csv
import os
import random
import glob
import tempfile
import re
import shutil
import requests
import json
import socket
import dns.resolver
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
from flask import Flask
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.common.action_chains import ActionChains
from selenium.webdriver.common.keys import Keys
from webdriver_manager.chrome import ChromeDriverManager
from sqlalchemy.exc import OperationalError, IntegrityError
from db import init_db, db, Domain, RiskReputation, mark_domain_as_processed, fetch_domains_from_db
from proxy_manager import load_proxies, get_working_proxy
import datetime
import logging




# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('web_analysis.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# API Keys
GOOGLE_SAFE_BROWSING_API_KEY = "AIzaSyDOOpCFKlZhzzCHqlVaFhdxgGN4WsshV1A"
VIRUSTOTAL_API_KEY = "4b5e174dad3b6fceea8afd4512676721436439dc662d7969df59e6d46c1c6dfc"
SPAMHAUS_USERNAME = "yahiko150@aol.com"
SPAMHAUS_PASSWORD = "CCss::1578&&"
TOKEN_FILE = "spamhaus_token.json"

# List of DNSBL services to check
DNSBL_SERVICES = [
    "zen.spamhaus.org",
    "bl.spamcop.net",
    "dnsbl.sorbs.net",
    "b.barracudacentral.org",
    "bl.spameatingmonkey.net",
    "dnsbl-1.uceprotect.net",
]

# Spamhaus Token Cache Functions
def save_token(token, expires_timestamp):
    """Save Spamhaus token to file."""
    data = {
        "token": token,
        "expires": expires_timestamp
    }
    with open(TOKEN_FILE, "w") as f:
        json.dump(data, f)
    logger.info("✅ New token saved.")

def get_cached_token():
    """Retrieve cached Spamhaus token if valid."""
    if not os.path.exists(TOKEN_FILE):
        return None
    try:
        with open(TOKEN_FILE, "r") as f:
            data = json.load(f)
        if data.get("token") and data.get("expires"):
            if int(time.time()) < int(data["expires"]):
                logger.info("✅ Using cached token")
                return data["token"]
    except Exception:
        pass
    return None

def access_token(username, password):
    """Retrieve or request a new Spamhaus API token."""
    token = get_cached_token()
    if token:
        return token

    logger.info("🔄 Requesting new token from Spamhaus...")
    login_endpoint = "https://api.spamhaus.org/api/v1/login"
    realm = "intel"

    login_data = {
        "username": username,
        "password": password,
        "realm": realm
    }

    try:
        response = requests.post(login_endpoint, json=login_data, timeout=10)
        if response.status_code == 200:
            token_data = response.json()
            token = token_data.get("token")
            expires_timestamp = int(token_data.get("expires"))
            if token:
                save_token(token, expires_timestamp)
                return token
            logger.error("❌ No token in response")
            return None
        else:
            logger.error(f"❌ Failed to get token: {response.status_code} - {response.text}")
            return None
    except Exception as e:
        logger.error(f"❌ Token request failed: {e}")
        return None




def get_user_agents():
    """Return a list of user agents for rotation."""
    return [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:89.0) Gecko/20100101 Firefox/89.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.1.1 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/92.0.4515.107 Safari/537.36",
    ]

def is_valid_domain(domain):
    """Validate if the input is a plausible domain name."""
    if not domain or not isinstance(domain, str):
        return False
    domain_regex = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$'
    if re.match(domain_regex, domain) and domain != "Domain/URL":
        return True
    return False

def human_like_type(element, text):
    """Type text with random delays to simulate human behavior."""
    for char in text:
        element.send_keys(char)
        time.sleep(random.uniform(0.05, 0.2))

def human_like_mouse_move(driver, element):
    """Simulate human-like mouse movement to an element."""
    try:
        actions = ActionChains(driver)
        actions.move_by_offset(random.randint(-100, 100), random.randint(-100, 100))
        actions.move_to_element(element)
        actions.pause(random.uniform(0.2, 0.8))
        actions.perform()
        return True
    except Exception as e:
        logger.error(f"Mouse move error: {str(e)}")
        return False

def random_scroll(driver):
    """Perform random scrolling to simulate human behavior."""
    try:
        scroll_pos = random.randint(100, 500)
        driver.execute_script(f"window.scrollBy(0, {scroll_pos});")
        time.sleep(random.uniform(0.3, 1.2))
        return True
    except Exception as e:
        logger.error(f"Scroll error: {str(e)}")
        return False

def create_browser(proxy_str=None, download_dir=None, headless=False):
    """Create a Chrome browser instance with stealth options."""
    options = Options()
    options.add_argument("--disable-blink-features=AutomationControlled")
    options.add_experimental_option("excludeSwitches", ["enable-automation"])
    options.add_experimental_option('useAutomationExtension', False)
    options.add_argument("--disable-infobars")
    options.add_argument("--disable-extensions")
    options.add_argument("--disable-gpu")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")

    if download_dir:
        prefs = {
            "download.default_directory": download_dir,
            "download.prompt_for_download": False,
            "download.directory_upgrade": True,
            "safebrowsing.enabled": True,
            "profile.default_content_settings.popups": 0
        }
        options.add_experimental_option("prefs", prefs)

    if proxy_str:
        options.add_argument(f"--proxy-server={proxy_str}")

    user_agent = random.choice(get_user_agents())
    options.add_argument(f"user-agent={user_agent}")

    try:
        driver = webdriver.Chrome(
            service=Service(ChromeDriverManager().install()),
            options=options
        )
        driver.execute_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined})")
        return driver
    except Exception as e:
        logger.error(f"Browser creation failed: {str(e)}")
        return None

def check_google_safe_browsing(domain):
    """Check Google Safe Browsing using API key."""
    if not is_valid_domain(domain):
        logger.warning(f"Skipping Google Safe Browsing for invalid domain: {domain}")
        return 'Error'
    if not GOOGLE_SAFE_BROWSING_API_KEY:
        logger.warning(f"Google Safe Browsing check skipped for {domain}: No API key")
        return 'API key required'
    api_url = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SAFE_BROWSING_API_KEY}"
    payload = {
        "client": {"clientId": "da-checker-script", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": f"http://{domain}"}]
        }
    }
    headers = {"Content-Type": "application/json"}
    try:
        response = requests.post(api_url, data=json.dumps(payload), headers=headers, timeout=10)
        data = response.json()
        if 'matches' in data:
            return 'Unsafe'
        return 'Safe'
    except Exception as e:
        logger.error(f"Google Safe Browsing check failed for {domain}: {e}")
        return 'Error'

def check_malware_virustotal(domain):
    """Check malware via VirusTotal domain report using API key."""
    if not is_valid_domain(domain):
        logger.warning(f"Skipping VirusTotal for invalid domain: {domain}")
        return 'Error'
    if not VIRUSTOTAL_API_KEY:
        logger.warning(f"VirusTotal check skipped for {domain}: No API key")
        return 'API key required'
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    try:
        response = requests.get(url, headers=headers, timeout=10)
        if response.status_code == 429:
            logger.warning(f"Rate limit exceeded for {domain}. Waiting...")
            time.sleep(60)
            return check_malware_virustotal(domain)  # Retry
        data = response.json()
        stats = data['data']['attributes']['last_analysis_stats']
        malicious = stats.get('malicious', 0)
        return 'Malicious' if malicious > 0 else 'Clean'
    except Exception as e:
        logger.error(f"VirusTotal check failed for {domain}: {e}")
        return 'Error'

def check_dnsbl(domain):
    """Check if the domain's IP is listed in DNSBL services."""
    if not is_valid_domain(domain):
        logger.warning(f"Skipping DNSBL for invalid domain: {domain}")
        return 'Error'
    try:
        ip = socket.gethostbyname(domain)
        logger.info(f"Resolved {domain} to IP: {ip}")
        
        reversed_ip = '.'.join(reversed(ip.split('.')))
        
        blacklists = []
        for dnsbl in DNSBL_SERVICES:
            query = f"{reversed_ip}.{dnsbl}"
            try:
                dns.resolver.resolve(query, 'A')
                blacklists.append(dnsbl)
                logger.info(f"{domain} listed in {dnsbl}")
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                pass
            except Exception as e:
                logger.warning(f"DNSBL check failed for {domain} on {dnsbl}: {e}")
        
        return ','.join(blacklists) if blacklists else 'None'
    except socket.gaierror:
        logger.error(f"Failed to resolve IP for {domain}")
        return 'Error'
    except Exception as e:
        logger.error(f"DNSBL check failed for {domain}: {e}")
        return 'Error'

def check_spamhaus_reputation(domain_to_check, username=SPAMHAUS_USERNAME, password=SPAMHAUS_PASSWORD):
    """Check Spamhaus domain reputation score."""
    if not is_valid_domain(domain_to_check):
        logger.warning(f"Skipping Spamhaus score for invalid domain: {domain_to_check}")
        return -1
    auth_token = access_token(username, password)
    if not auth_token:
        logger.error("❌ No valid token found. Generate a new one.")
        return -1

    query_endpoint = f"https://api.spamhaus.org/api/intel/v2/byobject/domain/{domain_to_check}"
    headers = {
        "Authorization": f"Bearer {auth_token}"
    }

    try:
        response = requests.get(query_endpoint, headers=headers, timeout=10)
        if response.status_code == 200:
            data = response.json()
            domain_score = data.get("score")
            if domain_score is not None:
                logger.info(f"⭐ Domain '{domain_to_check}' score: {domain_score}")
                return domain_score
            else:
                logger.warning("⚠️ No score found for this domain.")
                return -1
        elif response.status_code == 429:
            logger.warning(f"Rate limit exceeded for {domain_to_check}. Waiting...")
            time.sleep(60)
            return check_spamhaus_reputation(domain_to_check, username, password)
        else:
            logger.error(f"❌ API Error: {response.status_code} - {response.text}")
            return -1
    except Exception as e:
        logger.error(f"❌ Connection error for {domain_to_check}: {e}")
        return -1

def parse_inbound_links(value):
    """Parse Inbound Links value, handling formats like '1,234', '1.23K', '1.23M'."""
    if not value or str(value).strip().lower() in ('n/a', 'na', '-', '', 'null'):
        return 0
    try:
        value = str(value).strip().lower()
        if 'k' in value:
            return int(float(value.replace('k', '')) * 1000)
        elif 'm' in value:
            return int(float(value.replace('m', '')) * 1000000)
        else:
            return int(re.sub(r'[^\d]', '', value))
    except (ValueError, TypeError) as e:
        logger.error(f"Invalid Inbound Links value: {value}, error: {str(e)}")
        return 0

def save_to_database(app, results):
    """Save scraped data to the database."""
    with app.app_context():
        max_retries = 3
        retry_delay = 5
        for attempt in range(max_retries):
            try:
                for result in results:
                    domain_name, da, pa, ss, inbound_links, safe_browsing, malware_status, dnsbl_listed, spamhaus_score = result
                    logger.info(f"Saving data for domain: {domain_name}, DA: {da}, PA: {pa}, SS: {ss}, "
                                f"Inbound Links: {inbound_links}, Safe Browsing: {safe_browsing}, "
                                f"Malware Status: {malware_status}, DNSBL: {dnsbl_listed}, Spamhaus Score: {spamhaus_score}")

                    if not is_valid_domain(domain_name):
                        logger.warning(f"Skipping invalid domain: {domain_name}")
                        continue

                    domain = db.session.query(Domain).filter(Domain.domain_name == domain_name).first()
                    if not domain:
                        domain = Domain(domain_name=domain_name)
                        db.session.add(domain)
                        db.session.flush()

                    DA = int(da) if da and str(da).strip().isdigit() else None
                    PA = int(pa) if pa and str(pa).strip().isdigit() else None

                    def parse_ss(value):
                        if not value:
                            return -1
                        value = str(value).strip().lower()
                        if value in ('n/a', 'na', '-', '', 'null'):
                            return -1
                        digits = re.search(r'\d+', value)
                        return int(digits.group()) if digits else -1

                    SS = parse_ss(ss)
                    inbound_links_count = parse_inbound_links(inbound_links)
                    spamhaus_score_float = float(spamhaus_score) if isinstance(spamhaus_score, (int, float)) and spamhaus_score >= 0 else -1

                    with db.session.no_autoflush:
                        risk_rep = db.session.query(RiskReputation).filter_by(domain_id=domain.domain_id).first()
                        if risk_rep:
                            risk_rep.da = DA
                            risk_rep.pa = PA
                            risk_rep.ss = SS

                            risk_rep.inbound_links = inbound_links_count
                            risk_rep.safe_browsing = safe_browsing
                            risk_rep.malware_status = malware_status
                            risk_rep.dnsbl_listed = dnsbl_listed
                            risk_rep.spamhaus_score = spamhaus_score_float
                            risk_rep.updated_at = datetime.datetime.utcnow()
                        else:
                            risk_rep = RiskReputation(
                                domain_id=domain.domain_id,
                                da=DA,
                                pa=PA,
                                ss=SS,
                                inbound_links=inbound_links_count,
                                safe_browsing=safe_browsing,
                                malware_status=malware_status,
                                dnsbl_listed=dnsbl_listed,
                                spamhaus_score=spamhaus_score_float,
                                updated_at=datetime.datetime.utcnow()
                            )
                            db.session.add(risk_rep)
                        # ✅ mark domain as processed once risk reputation is saved
                        mark_domain_as_processed(domain.domain_id)
                        
                db.session.commit()
                logger.info(f"Saved {len(results)} valid records to database")
                return True
            except IntegrityError as e:
                db.session.rollback()
                logger.error(f"Database integrity error (attempt {attempt + 1}/{max_retries}): {e}")
                return False
            except OperationalError as e:
                db.session.rollback()
                logger.error(f"Database operational error (attempt {attempt + 1}/{max_retries}): {e}")
                if "too many clients" in str(e).lower() and attempt < max_retries - 1:
                    logger.info(f"Retrying after {retry_delay} seconds...")
                    time.sleep(retry_delay)
                    continue
                return False
            except Exception as e:
                db.session.rollback()
                logger.error(f"Unexpected database error: {e}")
                return False

def process_csv_row(row, header=None):
    """Process a CSV row to extract DA, PA, SS, Inbound Links, Safe Browsing, Malware Status, DNSBL, and Spamhaus."""
    if len(row) < 6 or (header and len(header) < 6):
        logger.warning(f"Skipping invalid row (too few columns): {row}")
        return None
    domain = row[0].strip()
    if not is_valid_domain(domain) or any('â–²â–¼' in cell for cell in row):
        logger.debug(f"Skipping header or invalid domain: {domain}")
        return None
    inbound_links_index = 5
    if header:
        for i, col in enumerate(header):
            if 'inbound links' in col.lower() or 'backlinks' in col.lower() or 'external links' in col.lower():
                inbound_links_index = i
                break
    safe_browsing = check_google_safe_browsing(domain)
    malware_status = check_malware_virustotal(domain)
    dnsbl_listed = check_dnsbl(domain)
    spamhaus_score = check_spamhaus_reputation(domain)
    return [domain, row[1].strip(), row[2].strip(), row[3].strip(), row[inbound_links_index].strip(), safe_browsing, malware_status, dnsbl_listed, spamhaus_score]

def wait_for_download_complete(download_dir, timeout=60):
    """Wait for CSV download to complete and return the file path."""
    start_time = time.time()
    while time.time() - start_time < timeout:
        time.sleep(1)
        files = glob.glob(os.path.join(download_dir, "*.csv"))
        if files:
            files.sort(key=os.path.getctime, reverse=True)
            latest_file = files[0]
            if os.path.getsize(latest_file) > 100:
                return latest_file
    return None

def clear_download_directory(download_dir):
    """Clear the download directory."""
    try:
        for filename in os.listdir(download_dir):
            file_path = os.path.join(download_dir, filename)
            if os.path.isfile(file_path):
                os.unlink(file_path)
    except Exception as e:
        logger.error(f"Error clearing download directory: {str(e)}")

def cleanup_downloads(download_dir):
    """Clean up temporary download directory."""
    try:
        if os.path.exists(download_dir):
            shutil.rmtree(download_dir)
    except Exception as e:
        logger.error(f"Cleanup failed: {str(e)}")

def get_thread_safe_download_dir():
    """Create a unique temp dir for each thread."""
    return tempfile.mkdtemp(prefix=f"da_thread_{random.randint(10000, 99999)}_")

def worker_task(domains, proxy_str, headless=False):
    """Task executed by each thread."""
    if not domains:
        return []
    download_dir = get_thread_safe_download_dir()
    try:
        results = scrape_batch(domains, download_dir, proxy_str=proxy_str, headless=headless)
        return results
    finally:
        cleanup_downloads(download_dir)

def scrape_batch(domains, download_dir, proxy_str=None, headless=False):
    """Scrape DA, PA, SS, Inbound Links, Safe Browsing, Malware Status, DNSBL, and Spamhaus for a batch of domains."""
    driver = create_browser(proxy_str=proxy_str, download_dir=download_dir, headless=headless)
    if not driver:
        logger.error(f"⚠️ Browser failed to start for batch: {domains}")
        return [[domain, "ERROR", "ERROR", "ERROR", "0", "Error", "Error", "Error", -1] for domain in domains]

    try:
        clear_download_directory(download_dir)
        logger.info(f"[{threading.get_ident()%10000}] Opening dapacheckerpro.com...")
        driver.get("https://dapacheckerpro.com/")
        time.sleep(random.uniform(1.5, 3.5))

        try:
            consent_button = WebDriverWait(driver, 5).until(
                EC.element_to_be_clickable((By.XPATH, "//button[contains(., 'Consent')]"))
            )
            consent_button.click()
            logger.info(f"[{threading.get_ident()%10000}] Clicked consent button")
            time.sleep(random.uniform(0.5, 1.5))
        except:
            logger.info(f"[{threading.get_ident()%10000}] No consent popup found or already handled")

        random_scroll(driver)
        wait = WebDriverWait(driver, 25)
        textarea = wait.until(EC.element_to_be_clickable((By.ID, "urls-input")))
        driver.execute_script("arguments[0].scrollIntoView({block: 'center'});", textarea)
        time.sleep(random.uniform(0.5, 1.0))

        human_like_mouse_move(driver, textarea)
        time.sleep(random.uniform(0.5, 1.0))

        actions = ActionChains(driver)
        actions.click(textarea).perform()
        time.sleep(random.uniform(0.5, 1.0))
        actions.key_down(Keys.CONTROL).send_keys("a").key_up(Keys.CONTROL).send_keys(Keys.BACKSPACE).perform()
        time.sleep(random.uniform(0.3, 0.7))

        logger.info(f"[{threading.get_ident()%10000}] Submitting {len(domains)} domains...")
        for i, domain in enumerate(domains):
            if i > 0:
                textarea.send_keys(Keys.ENTER)
                time.sleep(random.uniform(0.2, 0.5))
            human_like_type(textarea, domain)

        try:
            submit_button = wait.until(EC.element_to_be_clickable((By.ID, "urls-submit")))
        except:
            submit_button = wait.until(EC.element_to_be_clickable((By.XPATH, "//button[contains(., 'Check Authority')]")))
        human_like_mouse_move(driver, submit_button)
        time.sleep(random.uniform(0.5, 1.5))
        submit_button.click()

        logger.info(f"[{threading.get_ident()%10000}] Waiting for results...")
        time.sleep(random.uniform(10, 20))
        for _ in range(random.randint(1, 3)):
            random_scroll(driver)
            time.sleep(random.uniform(1, 3))

        download_button = wait.until(EC.element_to_be_clickable((By.ID, "download-stats")))
        human_like_mouse_move(driver, download_button)
        time.sleep(random.uniform(0.5, 1.0))
        download_button.click()

        logger.info(f"[{threading.get_ident()%10000}] Waiting for CSV download...")
        csv_file = wait_for_download_complete(download_dir)
        results = []

        if csv_file:
            logger.info(f"[{threading.get_ident()%10000}] Processing CSV: {os.path.basename(csv_file)}")
            with open(csv_file, "r", encoding="utf-8") as f:
                reader = csv.reader(f)
                header = next(reader)
                logger.debug(f"CSV Header: {header}")
                for row in reader:
                    logger.debug(f"Processing row: {row}")
                    processed = process_csv_row(row, header)
                    if processed:
                        results.append(processed)
            try:
                os.remove(csv_file)
            except:
                pass
        else:
            logger.warning(f"[{threading.get_ident()%10000}] CSV download failed. Falling back to table scrape.")
            results = fallback_table_scrape(driver, domains)

        return results

    except Exception as e:
        logger.error(f"[{threading.get_ident()%10000}] Scraping error: {str(e)}")
        return [[domain, "ERROR", "ERROR", "ERROR", "0", "Error", "Error", "Error", -1] for domain in domains]
    finally:
        driver.quit()

def fallback_table_scrape(driver, domains):
    """Fallback method to scrape DA, PA, SS, Inbound Links, Safe Browsing, Malware Status, DNSBL, and Spamhaus from table."""
    try:
        wait = WebDriverWait(driver, 15)
        table = wait.until(EC.visibility_of_element_located((By.ID, "result_table")))
        wait.until(EC.presence_of_element_located((By.CSS_SELECTOR, "#result_table tbody tr")))
        time.sleep(2)
        header_row = table.find_element(By.CSS_SELECTOR, "thead tr")
        headers = header_row.find_elements(By.TAG_NAME, "th")
        header_texts = [h.text.strip().lower() for h in headers]
        inbound_links_index = 5
        for i, col in enumerate(header_texts):
            if 'inbound links' in col or 'backlinks' in col or 'external links' in col:
                inbound_links_index = i
                break

        rows = table.find_elements(By.CSS_SELECTOR, "tbody tr")
        results = []
        for row in rows:
            cols = row.find_elements(By.TAG_NAME, "td")
            if len(cols) > inbound_links_index:
                domain = cols[0].text.strip()
                row_data = [domain, cols[1].text.strip(), cols[2].text.strip(), cols[3].text.strip(), cols[inbound_links_index].text.strip()]
                logger.debug(f"Table row: {row_data}")
                processed = process_csv_row(row_data, header_texts)
                if processed:
                    results.append(processed)
        logger.info(f"Scraped {len(results)} records from table (fallback)")
        return results
    except Exception as e:
        logger.error(f"Table scraping failed: {str(e)}")
        return [[domain, "ERROR", "ERROR", "ERROR", "0", "Error", "Error", "Error", -1] for domain in domains]

def main(submitted_domains=None):
    """Main function for parallel scraping."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")
    logger = logging.getLogger(__name__)
    logger.info("🚀 Starting parallel scraper...")

    app = Flask(__name__)
    app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://admin:ems123@localhost:5432/domains_scrape'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    init_db(app)

    try:
        with app.app_context():
            # Lire les domaines
            all_domains = fetch_domains_from_db(submitted_domains=submitted_domains)
            if not all_domains:
                logger.error("❌ No domains to scrape. Exiting.")
                return False

            BATCH_SIZE = 10
            MAX_THREADS = min(8, len(all_domains))
            HEADLESS = False

            # Load proxies
            raw_proxies = load_proxies()
            proxies = [f"http://{p}" for p in raw_proxies if p]
            if not proxies:
                logger.warning("No valid proxies loaded. Proceeding without proxies.")

            def get_proxy_for_thread(i):
                return proxies[i % len(proxies)] if proxies else None

            # Split domains into batches
            batches = [all_domains[i:i + BATCH_SIZE] for i in range(0, len(all_domains), BATCH_SIZE)]
            logger.info(f"📬 Total domains: {len(all_domains)} → {len(batches)} batches of {BATCH_SIZE}")
            logger.info(f"🧵 Running with {MAX_THREADS} threads (headless={HEADLESS})")

            results = []
            

            # Traitement parallèle
            def thread_worker(batch, i):
                proxy = get_proxy_for_thread(i)
                return worker_task(batch, proxy, HEADLESS)

            with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
                future_to_batch = {executor.submit(thread_worker, batch, i): batch for i, batch in enumerate(batches)}

                for future in as_completed(future_to_batch):
                   
                    batch = future_to_batch[future]
                    logger.info(f"Processing batch ")
                    try:
                        batch_results = future.result(timeout=150)
                        if batch_results:
                            results.extend(batch_results)
                            save_to_database(app, batch_results)
                        time.sleep(random.uniform(0.5, 2.0))  # rate limit
                    except Exception as e:
                        logger.error(f"❌ Thread failed for batch : {str(e)}")

            logger.info(f"✅ Scraping completed! Processed {len(results)} records.")
            return True

    except Exception as e:
        logger.error(f"Fatal error in scraper main: {str(e)}", exc_info=True)
        return False


if __name__ == "__main__":
    main()