import sys
import os
import json

backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.insert(0, backend_dir)

from backend.src.ai_lookup.gemini import gemini
from backend.src.database_lookup.google_safe_browse import google_safe_browse
from backend.src.database_lookup.virustotal import check_virustotal
from backend.src.sandbox.sandbox import sandbox_check
from concurrent.futures import ThreadPoolExecutor, as_completed

import time

def parallel(url):
    results = {
        "gemini": None,
        "google_safe_browse": None,
        "virustotal": None,
        "sandbox": None,
        "errors": {}
    }
    
    checks = {
        "gemini": lambda: gemini(url),
        "google_safe_browse": lambda: google_safe_browse(url),
        "virustotal": lambda: check_virustotal(url),
        "sandbox": lambda: sandbox_check(url)
    }
    
    # Run all checks in parallel
    with ThreadPoolExecutor(max_workers=4) as executor:
        # Submit all tasks
        future_to_check = {
            executor.submit(func): name 
            for name, func in checks.items()
        }
        
        # Collect results as they complete
        for future in as_completed(future_to_check):
            check_name = future_to_check[future]
            
            try:
                result = future.result(timeout=30)  # 30 second timeout
                results[check_name] = result
            except Exception as e:
                results["errors"][check_name] = str(e)
    
    return results


def is_url_safe(url):
    # Convenience function: returns True if URL is safe, False if malicious.
    results = parallel(url)

    with open("results.json", "w") as file:
        json.dump(results, file, indent=4)

    gemini_bad = "attack detected" in str(results.get("gemini", "")).lower()
    gsb_bad = len(results.get("google_safe_browse", [])) > 0
    vt_bad = results.get("virustotal", {}).get("malicious", 0) > 0
    sandbox_bad = results.get("sandbox", {}).get("verdict") == "not clean"
    
    return not (gemini_bad or gsb_bad or vt_bad or sandbox_bad)