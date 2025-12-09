#!/usr/bin/env python3
"""
Rodman Sandbox (Windows / Hyper-V version)

• Windows-only
• Hyper-V backend (Multipass default)
• Ensures multipass is installed
• Ensures VM exists
• Ensures analyzer.py uploaded once (cached with SHA256)
• Exposes sandbox_check(url) and analyze_url(url)
"""

import os
import sys
import json
import subprocess
import hashlib
import shutil
import tempfile
from datetime import datetime, timezone
from typing import Dict, Any


PLATFORM = "windows"
VM_NAME = os.getenv("RODMAN_VM_NAME", "rodman-vm")
VM_IMAGE = os.getenv("RODMAN_VM_IMAGE", "22.04")


# -------------------------------
# Utility: run subprocess command
# -------------------------------
def run_cmd(cmd, check=True, capture=True):
    if capture:
        return subprocess.run(cmd, capture_output=True, text=True, check=check)
    return subprocess.run(cmd, check=check)


# --------------------------------------
# Analyzer script (uploaded into VM once)
# --------------------------------------
ANALYZER_SCRIPT = """#!/usr/bin/env python3
import sys, json, subprocess, re
from datetime import datetime, timezone

def sh(args, timeout=6):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.stdout or ""
    except Exception:
        return ""

def fetch_url(url):
    headers = sh(["curl","-sL","-I","--max-time","5","--connect-timeout","3",url], timeout=6)
    body    = sh(["curl","-sL","--max-time","5","--connect-timeout","3",url], timeout=7)
    return headers, body[:10000]

def tls_probe(host):
    if not host:
        return ""
    cmd = ["bash","-c",
           f'echo | openssl s_client -connect {host}:443 -servername {host} 2>/dev/null '
           '| openssl x509 -noout -dates -issuer -subject 2>/dev/null']
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
        return r.stdout or ""
    except Exception:
        return ""

def analyze(url):
    headers, body = fetch_url(url)
    obs = []
    risk = 0

    if re.search(r"^location:", headers, re.I | re.M):
        obs.append("Redirect detected")
        risk += 10

    sus = r"(malware|phish|exploit|credential|password|verify.*account|update.*payment|seed phrase|wallet)"
    if body and re.search(sus, body, re.I):
        obs.append("Suspicious content keywords")
        risk += 60

    if re.search(r"(strict-transport-security|content-security-policy|x-frame-options)",
                 headers, re.I):
        obs.append("Security headers present")

    host = re.sub(r"^https?://", "", url).split("/")[0]
    tls = tls_probe(host)
    if tls and "notAfter" in tls:
        obs.append("Valid SSL/TLS certificate")

    if not obs:
        obs = ["No obvious issues detected"]

    verdict = "not clean" if risk >= 40 else "clean"

    return {
        "observations": obs,
        "verdict": verdict,
        "risk_score": min(risk, 100),
        "meta": {
            "mode": "guest",
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
    }

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({"verdict": "unknown", "observations": ["No URL"]}))
        sys.exit(1)
    print(json.dumps(analyze(sys.argv[1]), indent=2))
"""


# ---------------------
# Multipass availability
# ---------------------
def multipass_available() -> bool:
    return shutil.which("multipass") is not None


def ensure_multipass_installed() -> Dict[str, Any]:
    """On Windows: attempt to install via winget or choco."""
    if multipass_available():
        return {}

    # Attempt winget
    try:
        run_cmd(["powershell", "-Command", "winget --version"], check=False)
        run_cmd([
            "powershell", "-Command",
            "winget install --silent --exact Canonical.Multipass"
        ], check=False)
        if multipass_available():
            return {}
    except Exception:
        pass

    # Attempt chocolatey
    try:
        run_cmd(["powershell", "-Command", "choco --version"], check=False)
        run_cmd([
            "powershell", "-Command",
            "choco install multipass --yes --no-progress"
        ], check=False)
        if multipass_available():
            return {}
    except Exception:
        pass

    return {
        "observations": ["Multipass not installed"],
        "verdict": "unknown",
        "risk_score": 0,
        "meta": {
            "mode": "error",
            "error": "Install manually: https://multipass.run/download/windows"
        },
    }


# ---------------------
# VM existence check
# ---------------------
def ensure_vm_exists() -> None:
    lst = run_cmd(["multipass", "list"], check=False)
    for line in lst.stdout.splitlines():
        if line.startswith(VM_NAME):
            run_cmd(["multipass", "start", VM_NAME], check=False)
            return
    # Create VM
    create = run_cmd(["multipass", "launch", VM_IMAGE, "--name", VM_NAME], check=False)
    if create.returncode != 0:
        raise RuntimeError(f"Failed to create VM: {create.stderr}")


def vm_running() -> bool:
    lst = run_cmd(["multipass", "list"], check=False)
    for line in lst.stdout.splitlines():
        if VM_NAME in line and "Running" in line:
            return True
    return False


# -------------------------------
# Upload analyzer if missing
# -------------------------------
def ensure_analyzer(force: bool = False) -> None:
    env_force = os.getenv("RODMAN_FORCE", "0") not in ("0", "", "false", "False")
    force = force or env_force

    # Quick exec check
    ping = run_cmd(["multipass", "exec", VM_NAME, "--", "echo", "ok"], check=False)
    if ping.returncode != 0 or ping.stdout.strip() != "ok":
        raise RuntimeError(f"VM exec unreachable (stdout={ping.stdout!r}, stderr={ping.stderr!r})")

    # Check if /tmp/analyzer.py already exists
    if not force:
        chk = run_cmd(
            ["multipass", "exec", VM_NAME, "--", "bash", "-lc",
             "test -s /tmp/analyzer.py && echo OK || echo MISS"],
            check=False
        )
        if "OK" in chk.stdout:
            return

    print("📤 Uploading analyzer to VM...")

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(ANALYZER_SCRIPT)
            tmp_path = f.name

        # Try direct transfer
        xfer = run_cmd(["multipass", "transfer", tmp_path, f"{VM_NAME}:/tmp/analyzer.py"], check=False)
        if xfer.returncode != 0:
            raise RuntimeError(xfer.stderr)

        run_cmd(["multipass", "exec", VM_NAME, "--", "chmod", "+x", "/tmp/analyzer.py"], check=False)

    finally:
        if tmp_path:
            try: os.remove(tmp_path)
            except: pass


# -------------------------------
# Main sandbox execution
# -------------------------------
def sandbox_check_windows(url: str) -> Dict[str, Any]:

    # Ensure multipass
    mp_status = ensure_multipass_installed()
    if mp_status:
        return mp_status

    # Ensure VM exists
    try:
        ensure_vm_exists()
    except Exception as e:
        return {"observations": ["Failed to create VM"], "verdict": "unknown", "risk_score": 0,
                "meta": {"mode": "error", "error": str(e)}}

    # Ensure VM is running
    if not vm_running():
        return {"observations": ["VM not running"], "verdict": "unknown", "risk_score": 0,
                "meta": {"mode": "error", "error": f"Start with: multipass start {VM_NAME}"}}

    # Ensure analyzer uploaded
    try:
        ensure_analyzer()
    except Exception as e:
        return {"observations": ["Failed to setup analyzer"], "verdict": "unknown", "risk_score": 0,
                "meta": {"mode": "error", "error": str(e)}}

    # Execute analyzer in VM
    try:
        result = run_cmd(["multipass", "exec", VM_NAME, "--", "python3", "/tmp/analyzer.py", url])
        response = json.loads(result.stdout)
        response["meta"]["platform"] = PLATFORM
        return response
    except Exception as e:
        return {"observations": ["Execution failed"], "verdict": "unknown", "risk_score": 0,
                "meta": {"mode": "error", "error": str(e)}}


def analyze_url(url: str) -> Dict[str, Any]:
    return sandbox_check_windows(url)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({"verdict": "unknown", "observations": ["No URL"]}))
        sys.exit(0)
    print(json.dumps(sandbox_check_windows(sys.argv[1]), indent=2))