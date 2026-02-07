from datetime import datetime, timedelta
import requests
import json
import os
import time

TOKEN_FILE = "spamhaus_token.json"

dic = {
    404: 'Not found - The record is not listed',
    400: 'Bad request - syntax error in the request',
    401: 'Authorization failed - Token expired',
    403: 'Forbidden - Authorization denied',
    406: 'Not Acceptable - The requested Content-Type is not supported',
    429: 'Too Many Requests - Rate limiting in effect, decrease query rate',
    504: 'Gateway timeout - Query could not be successfully sent'
}

# ======== Token Cache Functions ========
def save_token(token, expires_timestamp):
    data = {
        "token": token,
        "expires": expires_timestamp
    }
    with open(TOKEN_FILE, "w") as f:
        json.dump(data, f)

def get_cached_token():
    if not os.path.exists(TOKEN_FILE):
        return None
    try:
        with open(TOKEN_FILE, "r") as f:
            data = json.load(f)
        if data.get("token") and data.get("expires"):
            if int(time.time()) < int(data["expires"]):
                return data["token"]
    except Exception:
        pass
    return None

# ======== Access Token ========
def access_token(username, password):
    token = get_cached_token()
    if token:
        print("✅ Using cached token")
        return token

    print("🔄 Requesting new token from Spamhaus...")
    login_endpoint = "https://api.spamhaus.org/api/v1/login"
    realm = "intel"

    login_data = {
        "username": username,
        "password": password,
        "realm": realm
    }

    response = requests.post(login_endpoint, json=login_data)
    if response.status_code == 200:
        token_data = response.json()
        token = token_data.get("token")
        expires_timestamp = int(token_data.get("expires"))  # Unix timestamp
        if token:
            save_token(token, expires_timestamp)
            print("✅ New token saved.")
            return token
        return None
    else:
        print(f"❌ Failed to get token: {response.status_code} - {response.text}")
        return None

# ======== Check Domain Reputation ========
def check_spamhaus_reputation(domain_to_check, username, password):
    auth_token = access_token(username, password)
    if not auth_token:
        print("❌ No valid token found. Generate a new one.")
        return None

    query_endpoint = f"https://api.spamhaus.org/api/intel/v2/byobject/domain/{domain_to_check}"
    headers = {
        "Authorization": f"Bearer {auth_token}"
    }

    try:
        response = requests.get(query_endpoint, headers=headers)
        if response.status_code == 200:
            data = response.json()
            domain_score = data.get("score")
            if domain_score is not None:
                print(f"⭐ Domain '{domain_to_check}' score: {domain_score}")
                return domain_score
            else:
                print("⚠️ No score found for this domain.")
                return None
        else:
            print(f"❌ API Error: {response.status_code} - {response.text}")
            return None
    except Exception as e:
        print(f"❌ Connection error: {e}")
        return None

# ======== Usage ========
USERNAME = "yahiko150@aol.com"
PASSWORD = "CCss::1578&&"

check_spamhaus_reputation("oberteuffer.com", USERNAME, PASSWORD)
