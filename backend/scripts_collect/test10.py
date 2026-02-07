import requests
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

def get_ssl_grade(domain, wait_time=5, max_retries=30):
    url = f"https://api.ssllabs.com/api/v3/analyze?host={domain}&fromCache=on&all=done&publish=off"
    
    for _ in range(max_retries):
        try:
            response = requests.get(url, timeout=30)
            data = response.json()
            
            if data.get("status") == "READY":
                endpoints = data.get("endpoints", [])
                if endpoints:
                    return endpoints[0].get("grade")
                return None
            elif data.get("status") == "ERROR":
                return None
            else:
                time.sleep(wait_time)
        except Exception as e:
            print(f"❌ Error for {domain}: {e}")
            time.sleep(wait_time)
    
    return None

domains = [
    "BrainBoosters.net",
    "Skillocity.com",
    "EduSprint.org",
    "LearnLoop.io",
    "MindForgeAcademy.com"
]

# Run in parallel
results = {}
with ThreadPoolExecutor(max_workers=5) as executor:  # ⚠ don’t put too high or SSL Labs will block you
    future_to_domain = {executor.submit(get_ssl_grade, d): d for d in domains}
    for future in as_completed(future_to_domain):
        domain = future_to_domain[future]
        try:
            results[domain] = future.result()
        except Exception as e:
            results[domain] = None
            print(f"❌ Failed {domain}: {e}")

start_time = time.time()

for d, grade in results.items():
    print(f"{d}: {grade}")

end_time = time.time()  # ⏱️ end

total_time = end_time - start_time
print(f"\n✅ Total execution time: {total_time:.2f} seconds")