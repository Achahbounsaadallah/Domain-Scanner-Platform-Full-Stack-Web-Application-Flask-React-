import random
import requests
import time
import logging

# Configure logging (shared with main script)
logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('logs.txt', encoding='utf-8'),
        logging.StreamHandler()
    ]
)

# Proxy configuration
PROXY_FILE = r'proxies.txt'
LOG_FILE = 'logs.txt'
TEST_URL = 'http://httpbin.org/ip'
TIMEOUT = 2

def load_proxies():
    """Load proxies from proxies.txt."""
    try:
        with open(PROXY_FILE, 'r', encoding='utf-8') as file:
            proxies = [line.strip() for line in file if line.strip()]
            logging.info(f"Loaded {len(proxies)} proxies from {PROXY_FILE}")
            return proxies
    except FileNotFoundError:
        logging.error(f"{PROXY_FILE} not found. Running without proxy.")
        return []
    except Exception as e:
        logging.error(f"Error loading proxies from {PROXY_FILE}: {e}")
        return []

def log_result(proxy, status, error=""):
    """Log proxy check results to logs.txt."""
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(LOG_FILE, 'a', encoding='utf-8') as log:
        if status == "OK":
            log.write(f"[{now}] ✅ Working proxy: {proxy}\n")
        else:
            log.write(f"[{now}] ❌ Failed proxy: {proxy} — {error}\n")

def check_proxy(proxy):
    """Check if a proxy is working by making a test request."""
    proxies = {
        "http": f"http://{proxy}",
        "https": f"http://{proxy}",
    }
    try:
        start_time = time.time()
        response = requests.get(TEST_URL, proxies=proxies, timeout=TIMEOUT)
        if response.status_code == 200:
            log_result(proxy, "OK")
            logging.debug(f"Proxy {proxy} took {time.time() - start_time:.2f} seconds")
            return True
        else:
            log_result(proxy, "FAIL", f"Status {response.status_code}")
            return False
    except Exception as e:
        log_result(proxy, "FAIL", str(e))
        return False

def get_working_proxy():
    """Get a working proxy from the list, or return None if none are available."""
    proxies = load_proxies()
    if not proxies:
        logging.warning("No proxies available.")
        return None
    random.shuffle(proxies)
    for proxy in proxies:
        if check_proxy(proxy):
            logging.info(f"Selected working proxy: {proxy}")
            return {
                "http": f"http://{proxy}",
                "https": f"http://{proxy}",
            }
    logging.warning("No working proxies found.")
    return None