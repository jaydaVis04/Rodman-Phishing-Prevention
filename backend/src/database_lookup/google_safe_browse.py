import requests, os

def google_safe_browse(url: str) -> list:
    # Directory containing this script: /rodman/src/databse_lookup
    here = os.path.dirname(__file__)
    # Go up two levels to /rodman
    project_root = os.path.abspath(os.path.join(here, '..', '..', '..'))
    # Build path to the /secret/gc_api_key.txt
    secret_path = os.path.join(project_root, 'secrets', 'gc_api_key.txt')
    # Get key from file
    API_KEY = open(secret_path).read()
    # Build payload
    data = {
        "client": {"clientId": "rodman", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    # Send request
    r = requests.post(
        f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={API_KEY}",
        json=data,
    ).json()
    # Analyze data
    if len(r) == 0:
        return []
    else:
        res = []
        matches = r["matches"]
        for match in matches:
            res.append(match["threatType"])

        return res