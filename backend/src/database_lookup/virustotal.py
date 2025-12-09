import requests, base64, os

def check_virustotal(url: str) -> dict:
    # Directory containing this script: /rodman/src/databse_lookup
    here = os.path.dirname(__file__)
    # Go up two levels to /rodman
    project_root = os.path.abspath(os.path.join(here, '..', '..', '..'))
    # Build path to the /secret/gc_api_key.txt
    secret_path = os.path.join(project_root, 'secrets', 'virustotal_api_key.txt')
    # Get key from file
    API_KEY = open(secret_path).read()
    # VT requires base64 URL encoding without padding (=)
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    headers = {"x-apikey": API_KEY}
    resp = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
    # If resp is ok
    if resp.status_code == 200:
        # Go down to json level of needed data
        data = resp.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        # Grab data with defaults 0 if not found
        malicious = stats.get("malicious", 0)
        phishing = stats.get("suspicious", 0)
        # Generate resp if counts, else none
        if malicious or phishing:
            return {
                "malicious": malicious,
                "phishing": phishing
            }
        else:
            return {}
    elif resp.status_code == 404:
        # URL not analyzed
        return {
            "NotAnalyzed": 1
        }
    else:
        # Something went wrong
        return {
            "Error": "{resp.status_code}::{resp.text[:200]}"
        }