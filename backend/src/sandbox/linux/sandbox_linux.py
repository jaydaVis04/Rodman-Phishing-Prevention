#!/usr/bin/env python3
"""
Rodman Sandbox (Linux) - Production Phishing Detector
Optimized VM-based analyzer with parallel network ops and smart heuristics
"""

import os
import sys
import json
import subprocess
import hashlib
import shutil
import tempfile
import base64
from datetime import datetime, timezone
from typing import Dict, Any


# ---------------------------------------------------------
# Configuration
# ---------------------------------------------------------

PLATFORM = "linux"
VM_NAME = os.getenv("RODMAN_VM_NAME", "rodman-vm")
VM_USER = "ubuntu"
VM_IMAGE = os.getenv("RODMAN_VM_IMAGE", "22.04")


# ---------------------------------------------------------
# Production Analyzer Script (runs inside VM)
# ---------------------------------------------------------

ANALYZER_SCRIPT = r"""#!/usr/bin/env python3
import sys, os, json, subprocess, re, time, hashlib, concurrent.futures
from datetime import datetime, timezone
from pathlib import Path

# ---------------- Configuration ----------------
BUDGET_MS = int(os.getenv("RODMAN_BUDGET_MS", "1500"))
deadline = time.monotonic() + (BUDGET_MS / 1000.0)

def time_left(): 
    return max(0.0, deadline - time.monotonic())

def within_budget(slack=0.05):
    return time_left() > slack

# ---------------- Brand Signatures ----------------
BRAND_FAVICON_SHA1 = {
    "apple": {"5ac0753bd34f060c6dbeabf00a5cdd6c5f0d9e1a"},
    "microsoft": {"b99bf3f04210c84a2320c3bc25e34d67e3e5e8ea"},
    "paypal": {"cbfa7ddfef278d37e6c2658bd14f364225c6b9c5"},
    "amazon": {"15d0e4ed9fa1943f2e6e02d6c1c0a8f9e2ce9f1e"},
}

BRAND_DOMAINS = {
    "apple": {"apple.com", "icloud.com", "me.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "aws.amazon.com"},
}

BAD_FAVICON_SHA1 = {
    "e242ed3bffccdf271b7fbaf34ed72d089537b42f",
}

# ---------------- Detection Constants ----------------
SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
              "buff.ly", "cutt.ly", "rb.gy", "rebrand.ly", "short.io")

SUS_TLDS = (".top", ".tk", ".gq", ".ml", ".ga", ".cf", ".zip", ".mov", ".cyou",
            ".click", ".country", ".work", ".xyz", ".cn", ".ru", ".info", ".us",
            ".download", ".loan", ".racing", ".science", ".quest", ".mom", ".icu",
            ".cc", ".pw", ".ws", ".site", ".online", ".space", ".club", ".live",
            ".vip", ".cam", ".fun", ".host", ".press", ".tokyo", ".world")

# Phishing-specific domain patterns
PHISH_PATTERNS = [
    re.compile(r"(login|signin|account|secure|verify|update|confirm|auth|billing|support)[-_.]", re.I),
    re.compile(r"[-_.](login|signin|verify|secure|auth|support|help|service)", re.I),
    re.compile(r"\d{4,}", re.I),  # Long number sequences
    re.compile(r"(invoice|document|ticket|case|id)[-_]\w+", re.I),
    re.compile(r"(web|app|my|user|customer|client)[-_]", re.I),
]

# Brand impersonation keywords in domain
BRAND_NAMES = (
    "paypal", "amazon", "microsoft", "apple", "google", "facebook", "meta",
    "netflix", "instagram", "twitter", "linkedin", "dropbox", "adobe",
    "coinbase", "binance", "metamask", "blockchain", "wallet", "crypto",
    "bank", "chase", "wellsfargo", "citibank", "usbank",
)

# Legitimate brand domains (whitelist)
LEGIT_DOMAINS = {
    "google.com", "youtube.com", "gmail.com", "gstatic.com", "googleapis.com", "google-analytics.com",
    "apple.com", "icloud.com", "me.com", "apple.co",
    "microsoft.com", "live.com", "office.com", "outlook.com", "windows.com", "bing.com",
    "amazon.com", "aws.amazon.com", "cloudfront.net", "a2z.com",
    "paypal.com", "paypal-search.com",
    "facebook.com", "fb.com", "fbcdn.net", "facebook.net",
    "meta.com", "whatsapp.com", "instagram.com",
    "netflix.com", "nflxvideo.net", "nflximg.net",
    "twitter.com", "x.com", "twimg.com",
    "linkedin.com", "licdn.com",
    "dropbox.com", "dropboxusercontent.com",
    "adobe.com", "adobelogin.com",
    "coinbase.com", "binance.com", "binance.us",
    "chase.com", "wellsfargo.com", "citibank.com", "usbank.com",
}

CRYPTO_BAIT = ("seed phrase", "recovery phrase", "wallet connect", "walletconnect",
               "metamask", "trust wallet", "coinbase wallet", "phantom wallet",
               "ledger", "claim airdrop", "free crypto", "nft mint", "connect wallet",
               "claim tokens", "verify wallet", "sync wallet")

BRAND_BAIT = ("verify account", "suspended account", "confirm identity",
              "update payment", "billing problem", "unusual activity",
              "security alert", "limited time", "claim reward", "tax refund",
              "package delivery", "reset password", "confirm email", "action required",
              "urgent", "expires", "click here", "verify now")

CONFUSABLES = {
    "а":"a", "е":"e", "о":"o", "с":"c", "р":"p", "х":"x", "у":"y", 
    "к":"k", "і":"i", "Α":"A", "Β":"B", "Ε":"E", "Ο":"O", "Ρ":"P",
    "α":"a", "ο":"o", "ρ":"p",
}

# ---------------- Helpers ----------------
def sh(args, timeout=6, text=True):
    try:
        to = min(timeout, max(0.2, time_left()))
        p = subprocess.run(args, capture_output=True, text=text, timeout=to,
                          stdin=subprocess.DEVNULL)
        return (p.stdout or ""), p.returncode
    except subprocess.TimeoutExpired:
        return "", 124
    except Exception:
        return "", 127

def sha1_hex(b: bytes) -> str:
    return hashlib.sha1(b).hexdigest() if b else ""

# ---------------- Parallel Fetching ----------------
def fetch_parallel(url, host):
    results = {"head": "", "body": "", "tls": "", "favicon": b""}
    
    if not within_budget():
        return results
    
    def get_head():
        out, _ = sh(["curl", "-sSIL", "--compressed", "--max-time", "5", url], 5.5)
        return out
    
    def get_body():
        out, _ = sh(["curl", "-sSL", "--compressed", "--max-time", "6", url], 6.5)
        return out[:60000]
    
    def get_tls():
        if not host:
            return ""
        cmd = ["bash", "-c",
               f"echo | timeout 5 openssl s_client -connect {host}:443 "
               f"-servername {host} 2>/dev/null | openssl x509 -noout -dates -issuer 2>/dev/null"]
        out, _ = sh(cmd, 5.5)
        return out
    
    def get_favicon():
        if not host:
            return b""
        scheme = "https" if url.lower().startswith("https") else "http"
        fav_url = f"{scheme}://{host}/favicon.ico"
        out, rc = sh(["curl", "-sSL", "--max-time", "3", fav_url], 3.5, text=False)
        return out if (rc == 0 and len(out) > 16) else b""
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        f_head = executor.submit(get_head)
        f_body = executor.submit(get_body)
        f_tls = executor.submit(get_tls)
        f_fav = executor.submit(get_favicon)
        
        try: results["head"] = f_head.result(timeout=max(0.5, time_left()))
        except: pass
        try: results["body"] = f_body.result(timeout=max(0.5, time_left()))
        except: pass
        try: results["tls"] = f_tls.result(timeout=max(0.5, time_left()))
        except: pass
        try: results["favicon"] = f_fav.result(timeout=max(0.5, time_left()))
        except: pass
    
    return results

# ---------------- URL Analysis ----------------
def host_of(url):
    m = re.match(r"^https?://([^/:?#]+)", url, re.I)
    return (m.group(1) if m else "").strip().lower()

def is_ip(h):
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", h))

def has_idn_spoof(h):
    if not h or len(h) < 3:
        return False
    non_ascii = any(ord(c) > 127 for c in h)
    ascii_seen = any(ord(c) < 128 for c in h)
    if not (non_ascii and ascii_seen):
        return False
    rep = "".join(CONFUSABLES.get(ch, ch) for ch in h)
    return sum(1 for a, b in zip(h, rep) if a != b) >= 1

def url_features(url):
    h = host_of(url)
    m = re.match(r"^https?://[^/]+(.*)$", url, re.I)
    path = m.group(1) if m else ""
    
    port_m = re.match(r"^https?://[^/:]+:(\d+)", url, re.I)
    port = port_m.group(1) if port_m else ""
    
    # Check if domain is legitimate
    is_legit = any(h == d or h.endswith("." + d) for d in LEGIT_DOMAINS)
    
    # Check for brand impersonation in domain (but not if it's the real brand)
    brand_in_domain = False
    if not is_legit:
        brand_in_domain = any(brand in h for brand in BRAND_NAMES)
    
    # Check for phishing patterns (skip for legit domains)
    phish_pattern_match = False
    if not is_legit:
        phish_pattern_match = any(pattern.search(h) for pattern in PHISH_PATTERNS)
    
    # Check for lookalike domains (multiple hyphens, numbers)
    hyphen_count = h.count("-")
    digit_count = sum(c.isdigit() for c in h)
    
    return {
        "host": h,
        "is_legit": is_legit,
        "subdomain_depth": h.count("."),
        "has_at": "@" in url,
        "path_len": len(path),
        "pct_encoded": url.count("%"),
        "shortener": any(h.endswith(s) for s in SHORTENERS),
        "sus_tld": any(h.endswith(t) for t in SUS_TLDS),
        "idn_spoof": has_idn_spoof(h),
        "ip_literal": is_ip(h),
        "non_std_port": port not in ("", "80", "443"),
        "https": url.lower().startswith("https://"),
        "punycode": h.startswith("xn--"),
        "long_host": len(h) > 50,
        "brand_in_domain": brand_in_domain,
        "phish_pattern": phish_pattern_match,
        "many_hyphens": hyphen_count >= 3,
        "many_digits": digit_count >= 4,
        "suspicious_path": any(kw in path.lower() for kw in ["login", "verify", "account", "secure", "auth"]),
    }

# ---------------- HTML Analysis ----------------
def html_features(head, body):
    head_l = (head or "").lower()
    body_l = (body or "").lower()
    
    has_password = bool(re.search(r'type=["\']?password', body_l))
    has_email = bool(re.search(r'type=["\']?email', body_l))
    has_text_input = len(re.findall(r'type=["\']?text', body_l))
    
    crypto_count = sum(1 for phrase in CRYPTO_BAIT if phrase in body_l)
    brand_count = sum(1 for phrase in BRAND_BAIT if phrase in body_l)
    
    # Check for external form actions (credential harvesting)
    form_actions = re.findall(r'<form[^>]+action=["\']?(https?://[^"\'\s>]+)', body_l)
    external_forms = len(form_actions)
    
    # Check for suspicious JavaScript
    has_eval = "eval(" in body_l
    has_unescape = "unescape(" in body_l
    has_fromcharcode = "fromcharcode" in body_l
    
    # Parked domain indicators
    parked_indicators = ["domain is for sale", "buy this domain", "parked domain", 
                        "domain name is registered", "under construction"]
    is_parked = any(ind in body_l for ind in parked_indicators)
    
    return {
        "redirect": bool(re.search(r"^location:", head, re.I | re.M)),
        "sec_headers": bool(re.search(r"(content-security-policy|strict-transport|x-frame)", head_l)),
        "has_login": bool(re.search(r"<form[^>]+(login|signin|password)", body_l)),
        "has_password": has_password,
        "has_email": has_email,
        "text_inputs": has_text_input,
        "crypto_bait": crypto_count,
        "brand_bait": brand_count,
        "many_scripts": len(re.findall(r"<script", body_l)) > 20,
        "iframes": len(re.findall(r"<iframe", body_l)),
        "obfuscated": int(has_eval) + int(has_unescape) + int(has_fromcharcode),
        "minimal": len(body_l.strip()) < 300,
        "meta_refresh": bool(re.search(r'http-equiv=["\']?refresh', body_l)),
        "external_forms": external_forms,
        "parked": is_parked,
    }

# ---------------- TLS Analysis ----------------
def tls_features(info):
    if not info or len(info) < 10:
        return {"present": False}
    
    l = info.lower()
    return {
        "present": True,
        "lets_encrypt": "let's encrypt" in l,
        "self_signed": "self signed" in l or "self-signed" in l,
    }

# ---------------- Favicon Analysis ----------------
def favicon_features(fav_bytes, host):
    if not fav_bytes or len(fav_bytes) < 16:
        return {"hash": "", "hits": []}
    
    fav_hash = sha1_hex(fav_bytes)
    hits = []
    
    if fav_hash in BAD_FAVICON_SHA1:
        hits.append("known_kit")
    
    for brand, hashes in BRAND_FAVICON_SHA1.items():
        if fav_hash in hashes:
            legit = BRAND_DOMAINS.get(brand, set())
            is_legit = any(host == d or host.endswith("." + d) for d in legit)
            if not is_legit:
                hits.append(f"brand_mismatch:{brand}")
    
    return {"hash": fav_hash, "hits": hits}

# ---------------- Scoring ----------------
def score(urlf, htmlf, tlsf, favf):
    # Legitimate domains get automatic clean score
    if urlf["is_legit"]:
        return 0
    
    s = 0
    
    # URL signals (more aggressive)
    if urlf["has_at"]:           s += 45
    if urlf["idn_spoof"]:        s += 60  # Automatic flag
    if urlf["punycode"]:         s += 40
    if urlf["ip_literal"]:       s += 40
    if urlf["sus_tld"]:          s += 35  # More weight to suspicious TLDs
    if urlf["shortener"]:        s += 20
    if urlf["brand_in_domain"]:  s += 30  # Brand name in suspicious domain
    if urlf["phish_pattern"]:    s += 35  # Phishing pattern in domain
    if urlf["many_hyphens"]:     s += 25
    if urlf["many_digits"]:      s += 20
    if urlf["suspicious_path"]:  s += 25
    if urlf["subdomain_depth"] >= 4: s += 25
    elif urlf["subdomain_depth"] >= 3: s += 15
    if urlf["long_host"]:        s += 15
    if urlf["non_std_port"]:     s += 20
    if not urlf["https"]:        s += 20
    if urlf["path_len"] > 150:   s += 15
    if urlf["pct_encoded"] > 5:  s += 15
    
    # HTML signals (more aggressive)
    crypto = htmlf["crypto_bait"]
    if crypto >= 3:              s += 60
    elif crypto >= 2:            s += 45
    elif crypto >= 1:            s += 30
    
    brand = htmlf["brand_bait"]
    if brand >= 3:               s += 55
    elif brand >= 2:             s += 40
    elif brand >= 1:             s += 25
    
    if htmlf["has_password"]:    s += 25
    if htmlf["has_email"]:       s += 15
    if htmlf["text_inputs"] >= 3: s += 20
    if htmlf["has_login"]:       s += 20
    if htmlf["redirect"]:        s += 15
    if htmlf["many_scripts"]:    s += 12
    if htmlf["iframes"] >= 3:    s += 18
    if htmlf["obfuscated"] >= 2: s += 25
    elif htmlf["obfuscated"] >= 1: s += 15
    if htmlf["minimal"]:         s += 15  # Minimal content is suspicious
    if htmlf["meta_refresh"]:    s += 18
    if htmlf["external_forms"] > 0: s += 30
    
    # TLS signals
    if not tlsf["present"]:      s += 25  # No TLS is very suspicious
    if tlsf.get("self_signed"):  s += 20
    
    # Favicon signals
    if "known_kit" in favf["hits"]:     s += 50
    if any("brand_mismatch" in h for h in favf["hits"]): s += 45
    
    # Security bonus (less generous)
    if htmlf["sec_headers"]:     s -= 5
    if htmlf["parked"]:          s -= 20  # Parked domains are usually not phishing
    
    return max(0, min(100, s))

def verdict_from(score):
    # More aggressive thresholds
    if score >= 45: return "not clean"
    if score >= 25: return "suspicious"
    if score <= 10: return "clean"
    return "unknown"

# ---------------- Main Analyzer ----------------
def analyze(url):
    if not url or not re.match(r"^https?://", url, re.I):
        return {
            "observations": ["Invalid URL format"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {"mode": "guest", "timestamp": datetime.now(timezone.utc).isoformat()}
        }
    
    urlf = url_features(url)
    host = urlf["host"]
    
    # Early exit: strong IDN spoof signal
    if urlf["idn_spoof"]:
        return {
            "observations": ["IDN homoglyph attack detected"],
            "verdict": "not clean",
            "risk_score": 80,
            "meta": {
                "mode": "guest",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "early_exit": "idn_spoof"
            }
        }
    
    # Parallel network fetch
    data = fetch_parallel(url, host)
    
    htmlf = html_features(data["head"], data["body"])
    tlsf = tls_features(data["tls"])
    favf = favicon_features(data["favicon"], host)
    
    s = score(urlf, htmlf, tlsf, favf)
    
    # Build observations
    obs = []
    
    # URL
    if urlf["idn_spoof"]:     obs.append("IDN homoglyph detected")
    if urlf["punycode"]:      obs.append("Punycode domain")
    if urlf["has_at"]:        obs.append("'@' symbol in URL")
    if urlf["ip_literal"]:    obs.append("IP address instead of domain")
    if urlf["shortener"]:     obs.append("URL shortener")
    if urlf["sus_tld"]:       obs.append(f"Suspicious TLD (.{host.split('.')[-1]})")
    if urlf["brand_in_domain"]: obs.append("Brand name in domain")
    if urlf["phish_pattern"]: obs.append("Phishing pattern in domain structure")
    if urlf["many_hyphens"]:  obs.append("Multiple hyphens in domain")
    if urlf["many_digits"]:   obs.append("Many digits in domain")
    if urlf["suspicious_path"]: obs.append("Suspicious keywords in URL path")
    if urlf["non_std_port"]:  obs.append("Non-standard port")
    if not urlf["https"]:     obs.append("No HTTPS")
    if urlf["long_host"]:     obs.append("Unusually long hostname")
    
    # HTML
    if htmlf["crypto_bait"] > 0:
        obs.append(f"Crypto-related bait ({htmlf['crypto_bait']} keywords)")
    if htmlf["brand_bait"] > 0:
        obs.append(f"Brand impersonation language ({htmlf['brand_bait']} keywords)")
    if htmlf["has_login"] or htmlf["has_password"]:
        obs.append("Credential harvesting form")
    if htmlf["has_email"]:
        obs.append("Email input field")
    if htmlf["text_inputs"] >= 3:
        obs.append(f"Multiple text input fields ({htmlf['text_inputs']})")
    if htmlf["redirect"]:
        obs.append("HTTP redirect")
    if htmlf["many_scripts"]:
        obs.append("Excessive scripts")
    if htmlf["iframes"] >= 3:
        obs.append(f"Multiple iframes ({htmlf['iframes']})")
    if htmlf["obfuscated"] >= 2:
        obs.append("Heavy JavaScript obfuscation")
    elif htmlf["obfuscated"] >= 1:
        obs.append("JavaScript obfuscation detected")
    if htmlf["minimal"]:
        obs.append("Minimal content")
    if htmlf["meta_refresh"]:
        obs.append("Meta refresh redirect")
    if htmlf["external_forms"] > 0:
        obs.append(f"Form posts to external domain")
    if htmlf["parked"]:
        obs.append("Appears to be parked domain")
    
    # TLS
    if not tlsf["present"]:
        obs.append("No TLS certificate")
    if tlsf.get("self_signed"):
        obs.append("Self-signed certificate")
    
    # Favicon
    if "known_kit" in favf["hits"]:
        obs.append("Favicon matches known phishing kit")
    for hit in favf["hits"]:
        if "brand_mismatch" in hit:
            brand = hit.split(":")[1]
            obs.append(f"Favicon matches {brand} but domain is not {brand}")
    
    if not obs:
        obs = ["No suspicious indicators"]
    
    return {
        "observations": obs,
        "verdict": verdict_from(s),
        "risk_score": s,
        "meta": {
            "mode": "guest",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "budget_ms": BUDGET_MS,
            "time_elapsed_ms": int((BUDGET_MS - time_left() * 1000))
        }
    }

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({
            "observations": ["No URL provided"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {"mode": "guest", "timestamp": datetime.now(timezone.utc).isoformat()}
        }))
        sys.exit(0)
    
    print(json.dumps(analyze(sys.argv[1]), indent=2))
"""


# ---------------------------------------------------------
# VM Management
# ---------------------------------------------------------

def run_cmd(cmd, check=True, capture=True):
    if capture:
        return subprocess.run(cmd, capture_output=True, text=True, check=check)
    return subprocess.run(cmd, check=check)


def multipass_available() -> bool:
    return shutil.which("multipass") is not None


def ensure_vm_exists() -> None:
    """Ensure VM exists and is running"""
    lst = run_cmd(["multipass", "list"], check=False)
    for line in (lst.stdout or "").splitlines():
        if line.startswith(VM_NAME):
            run_cmd(["multipass", "start", VM_NAME], check=False)
            return
    
    # Create new VM
    create = run_cmd(["multipass", "launch", VM_IMAGE, "--name", VM_NAME], check=False)
    if create.returncode != 0:
        raise RuntimeError(f"Failed to create VM: {create.stderr}")


def vm_running() -> bool:
    """Check if VM is running"""
    try:
        out = run_cmd(["multipass", "list"], check=False).stdout
        return any(VM_NAME in line and "Running" in line for line in out.splitlines())
    except:
        return False


# ---------------------------------------------------------
# Analyzer Upload (with caching)
# ---------------------------------------------------------

def ensure_analyzer(force: bool = False) -> None:
    """Upload analyzer to VM (cached by hash)"""
    env_force = os.getenv("RODMAN_FORCE", "0") not in ("0", "", "false")
    force = force or env_force
    
    local_hash = hashlib.sha256(ANALYZER_SCRIPT.encode()).hexdigest()
    
    # Check VM reachability
    ping = run_cmd(["multipass", "exec", VM_NAME, "--", "echo", "ok"], check=False)
    if (ping.stdout or "").strip() != "ok":
        raise RuntimeError(f"VM unreachable: {ping.stderr}")
    
    # Check if upload needed
    if not force:
        chk = run_cmd(
            ["multipass", "exec", VM_NAME, "--", "bash", "-c",
             "test -f /tmp/analyzer.py && echo OK || echo MISS"],
            check=False
        )
        if "OK" in (chk.stdout or ""):
            remote = run_cmd(
                ["multipass", "exec", VM_NAME, "--", "bash", "-c",
                 "sha256sum /tmp/analyzer.py | awk '{print $1}'"],
                check=False
            )
            if (remote.stdout or "").strip() == local_hash:
                return  # Already up to date
    
    print("📤 Uploading analyzer to VM...")
    
    # Write temp file
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write(ANALYZER_SCRIPT)
        tmp_path = f.name
    
    try:
        # Try direct transfer
        xfer = run_cmd(["multipass", "transfer", tmp_path, f"{VM_NAME}:/tmp/analyzer.py"], check=False)
        if xfer.returncode == 0:
            run_cmd(["multipass", "exec", VM_NAME, "--", "chmod", "+x", "/tmp/analyzer.py"], check=False)
        else:
            # Fallback: base64 upload
            b64 = base64.b64encode(ANALYZER_SCRIPT.encode()).decode()
            cmd = f"echo '{b64}' | base64 -d > /tmp/analyzer.py && chmod +x /tmp/analyzer.py"
            run_cmd(["multipass", "exec", VM_NAME, "--", "bash", "-c", cmd], check=True)
    finally:
        os.remove(tmp_path)
    
    # Verify upload
    verify = run_cmd(
        ["multipass", "exec", VM_NAME, "--", "bash", "-c",
         "sha256sum /tmp/analyzer.py | awk '{print $1}'"],
        check=False
    )
    if (verify.stdout or "").strip() != local_hash:
        raise RuntimeError("Analyzer hash mismatch after upload")


# ---------------------------------------------------------
# Main Sandbox Function
# ---------------------------------------------------------

def sandbox_check(url: str) -> Dict[str, Any]:
    """Run URL analysis in isolated VM"""
    
    # Check Multipass
    if not multipass_available():
        return {
            "observations": ["Multipass not installed"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {
                "mode": "error",
                "error": "Install Multipass: https://multipass.run"
            }
        }
    
    # Ensure VM exists
    try:
        ensure_vm_exists()
    except Exception as e:
        return {
            "observations": ["VM creation failed"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {"mode": "error", "error": str(e)}
        }
    
    # Ensure VM running
    if not vm_running():
        return {
            "observations": ["VM not running"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {
                "mode": "error",
                "error": f"Start VM: multipass start {VM_NAME}"
            }
        }
    
    # Upload analyzer
    try:
        ensure_analyzer()
    except Exception as e:
        return {
            "observations": ["Analyzer setup failed"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {"mode": "error", "error": str(e)}
        }
    
    # Execute analysis
    try:
        result = run_cmd([
            "multipass", "exec", VM_NAME, "--",
            "python3", "/tmp/analyzer.py", url
        ])
        
        response = json.loads(result.stdout)
        response["meta"]["platform"] = PLATFORM
        response["meta"]["vm_name"] = VM_NAME
        return response
        
    except json.JSONDecodeError as e:
        return {
            "observations": ["Invalid analyzer output"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {
                "mode": "error",
                "error": f"JSON parse error: {e}",
                "raw": result.stdout[:500] if result.stdout else ""
            }
        }
    except Exception as e:
        return {
            "observations": ["Execution failed"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {"mode": "error", "error": str(e)}
        }


# ---------------------------------------------------------
# CLI
# ---------------------------------------------------------

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({
            "observations": ["No URL provided"],
            "verdict": "unknown",
            "risk_score": 0
        }))
        sys.exit(1)
    
    result = sandbox_check(sys.argv[1])
    print(json.dumps(result, indent=2))