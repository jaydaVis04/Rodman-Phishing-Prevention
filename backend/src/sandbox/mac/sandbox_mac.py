#!/usr/bin/env python3
"""
Optimized Rodman Sandbox - Caches analyzer in VM
"""
import os
import sys
import json
import subprocess
import platform
from datetime import datetime, timezone
from typing import Dict, Any
import hashlib
import shutil
import tempfile
import base64


# Platform detection
def get_platform() -> str:
    s = platform.system().lower()
    if s == "darwin":
        return "macos"
    if s == "linux":
        return "linux"
    if s == "windows":
        return "windows"
    return "unknown"


PLATFORM = get_platform()
VM_NAME = os.getenv("RODMAN_VM_NAME", "rodman-vm")
VM_USER = os.getenv("RODMAN_VM_USER", "ubuntu")
VM_IMAGE = os.getenv("RODMAN_VM_IMAGE", "22.04")  # Ubuntu LTS by default


# Analyzer script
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


def run_cmd(cmd, check=True, capture=True):
    """Run command"""
    if capture:
        return subprocess.run(cmd, capture_output=True, text=True, check=check)
    return subprocess.run(cmd, check=check)


def vm_running() -> bool:
    """Check if VM is running"""
    try:
        result = run_cmd(["multipass", "list"], check=False)
        for line in result.stdout.split("\n"):
            if VM_NAME in line and "Running" in line:
                return True
    except:
        pass
    return False


def multipass_available() -> bool:
    """Return True if multipass CLI is callable."""
    mp = shutil.which("multipass")
    if not mp:
        return False
    try:
        run_cmd(["multipass", "--version"], check=False)
        return True
    except Exception:
        return False


def ensure_multipass_installed() -> Dict[str, Any]:
    """
    Ensure multipass is present. On Windows, best-effort install via winget/choco.
    Returns {} on success, or an error dict to bubble up.
    """
    if multipass_available():
        return {}

    if PLATFORM == "windows":
        # Try winget first
        try:
            winget = run_cmd(["powershell", "-Command", "winget --version"], check=False)
            if winget.returncode == 0:
                run_cmd([
                    "powershell", "-Command",
                    "winget install --silent --exact Canonical.Multipass"
                ], check=False)
                if multipass_available():
                    return {}
        except Exception:
            pass

        # Try chocolatey if available
        try:
            choco = run_cmd(["powershell", "-Command", "choco --version"], check=False)
            if choco.returncode == 0:
                run_cmd([
                    "powershell", "-Command",
                    "choco install multipass --yes --no-progress"
                ], check=False)
                if multipass_available():
                    return {}
        except Exception:
            pass

        return {
            "observations": ["Multipass not installed and auto-install failed or unavailable"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {
                "mode": "error",
                "error": "Install Multipass manually: https://multipass.run/download/windows"
            },
        }

    # macOS/Linux path: require manual install to avoid privileged installers here
    return {
        "observations": ["Multipass CLI not found"],
        "verdict": "unknown",
        "risk_score": 0,
        "meta": {
            "mode": "error",
            "error": f"Install Multipass for {PLATFORM}: https://multipass.run"
        },
    }


def ensure_vm_exists() -> None:
    """
    Ensure the VM exists (create if absent).
    Uses VM_IMAGE and VM_NAME.
    """
    # Check if VM exists
    lst = run_cmd(["multipass", "list"], check=False)
    for line in (lst.stdout or "").splitlines():
        if line.startswith(VM_NAME):
            run_cmd(["multipass", "start", VM_NAME], check=False)
            return

    # Create VM
    create = run_cmd([
        "multipass", "launch", VM_IMAGE, "--name", VM_NAME
    ], check=False)
    if create.returncode != 0:
        raise RuntimeError(f"failed to create VM: {create.stderr}")


def ensure_analyzer(force: bool = False) -> None:
    """
    Ensure /tmp/analyzer.py exists in the VM.
    - Upload once and reuse thereafter.
    - If RODMAN_FORCE=1 (or force=True), re-upload.
    - Fast path: multipass transfer
    - Fallback: base64 heredoc via multipass exec bash -lc ...
    """
    # Honor env override
    env_force = os.getenv("RODMAN_FORCE", "0") not in ("0", "", "false", "False")
    force = force or env_force

    # Quick sanity: can we exec in the VM?
    ping = run_cmd(["multipass", "exec", VM_NAME, "--", "echo", "ok"], check=False)
    if ping.returncode != 0 or (ping.stdout or "").strip() != "ok":
        raise RuntimeError(
            f"VM exec unreachable. Is it running? "
            f"(rc={ping.returncode}, stdout={ping.stdout!r}, stderr={ping.stderr!r})"
        )

    # Skip upload if already there and not forcing
    if not force:
        chk = run_cmd(
            ["multipass", "exec", VM_NAME, "--", "bash", "-lc",
             "test -s /tmp/analyzer.py && echo OK || echo MISS"],
            check=False
        )
        if "OK" in (chk.stdout or ""):
            return  # already present

    print("📤 Uploading analyzer to VM (one-time)...")

    # Try fast path first: transfer a temp file
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
            f.write(ANALYZER_SCRIPT)
            tmp_path = f.name

        try:
            # A) direct transfer
            xfer = run_cmd(
                ["multipass", "transfer", tmp_path,
                 f"{VM_NAME}:/tmp/analyzer.py"],
                check=False
            )
            if xfer.returncode != 0:
                raise RuntimeError(
                    f"multipass transfer failed: rc={xfer.returncode}, stderr={xfer.stderr!r}"
                )

            chmod = run_cmd(
                ["multipass", "exec", VM_NAME, "--", "chmod", "+x", "/tmp/analyzer.py"],
                check=False
            )
            if chmod.returncode != 0:
                raise RuntimeError(
                    f"chmod in VM failed: rc={chmod.returncode}, stderr={chmod.stderr!r}"
                )

        except Exception:
            # B) fallback: base64 heredoc
            b64 = base64.b64encode(ANALYZER_SCRIPT.encode("utf-8")).decode("ascii")
            cmd = (
                "cat <<'B64' | base64 -d > /tmp/analyzer.py\n"
                + b64 +
                "\nB64\n"
                "chmod +x /tmp/analyzer.py"
            )
            hb = run_cmd(
                ["multipass", "exec", VM_NAME, "--", "bash", "-lc", cmd],
                check=False
            )
            if hb.returncode != 0:
                raise RuntimeError(
                    f"heredoc upload failed: rc={hb.returncode}, stderr={hb.stderr!r}"
                )

        # Verify presence
        v = run_cmd(
            ["multipass", "exec", VM_NAME, "--", "bash", "-lc",
             "test -s /tmp/analyzer.py && echo OK || echo MISS"],
            check=False
        )
        if "OK" not in (v.stdout or ""):
            raise RuntimeError(
                f"analyzer not found after upload (stdout={v.stdout!r}, stderr={v.stderr!r})"
            )

    finally:
        if tmp_path:
            try:
                os.remove(tmp_path)
            except Exception:
                pass

    def _sha256_text(txt: str) -> str:
        h = hashlib.sha256()
        h.update(txt.encode("utf-8"))
        return h.hexdigest()

    local_sha = _sha256_text(ANALYZER_SCRIPT)

    # get remote sha (None if missing)
    r = run_cmd([
        "multipass", "exec", VM_NAME, "--", "bash", "-lc",
        "test -f /tmp/analyzer.py && sha256sum /tmp/analyzer.py | awk '{print $1}' || echo MISSING"
    ], check=False)

    remote_sha = (r.stdout or "").strip()
    if remote_sha in ("", "MISSING"):
        remote_sha = None

    # already good? bail fast
    if not force and remote_sha == local_sha:
        return

    print("📤 Uploading analyzer to VM…")

    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write(ANALYZER_SCRIPT)
        temp_path = f.name

    try:
        try:
            run_cmd(["multipass", "transfer", temp_path,
                     f"{VM_NAME}:/tmp/analyzer.py"])
            run_cmd(["multipass", "exec", VM_NAME, "--",
                     "chmod", "+x", "/tmp/analyzer.py"])
        except Exception:
            b64 = base64.b64encode(ANALYZER_SCRIPT.encode("utf-8")).decode("ascii")
            run_cmd([
                "multipass", "exec", VM_NAME, "--",
                "bash", "-lc",
                "cat <<'B64' | base64 -d > /tmp/analyzer.py\n"
                + b64 +
                "\nB64\nchmod +x /tmp/analyzer.py"
            ])

        # verify upload hash
        vr = run_cmd([
            "multipass", "exec", VM_NAME, "--",
            "bash", "-lc",
            "sha256sum /tmp/analyzer.py | awk '{print $1}'"
        ], check=False)
        new_sha = (vr.stdout or "").strip()
        if new_sha != local_sha:
            raise RuntimeError(f"Upload mismatch: have {new_sha}, want {local_sha}")

    finally:
        try:
            os.remove(temp_path)
        except Exception:
            pass


def sandbox_check_mac(url: str) -> Dict[str, Any]:
    """
    Run URL check in VM sandbox
    """

    # Ensure multipass exists (best effort on Windows)
    mp_status = ensure_multipass_installed()
    if mp_status:
        return mp_status

    # Ensure VM exists
    try:
        ensure_vm_exists()
    except Exception as e:
        return {
            "observations": ["Failed to create VM"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {"mode": "error", "error": str(e)}
        }

    # Check VM
    if not vm_running():
        return {
            "observations": ["VM not running"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {"mode": "error", "error": "VM not running. Start with: multipass start rodman-vm"}
        }

    # Ensure analyzer exists
    try:
        ensure_analyzer()
    except Exception as e:
        return {
            "observations": ["Failed to setup analyzer"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {"mode": "error", "error": str(e)}
        }

    # Run analyzer
    try:
        result = run_cmd([
            "multipass", "exec", VM_NAME, "--",
            "python3", "/tmp/analyzer.py", url
        ])

        response = json.loads(result.stdout)
        response["meta"]["platform"] = PLATFORM
        return response

    except json.JSONDecodeError as e:
        return {
            "observations": ["Invalid output"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {"mode": "error", "error": f"JSON parse error: {e}"}}
    except Exception as e:
        return {
            "observations": ["Execution failed"],
            "verdict": "unknown",
            "risk_score": 0,
            "meta": {"mode": "error", "error": str(e)}
        }


def analyze_url(url: str) -> Dict[str, Any]:
    """Simple callable wrapper — no CLI dependency."""
    return sandbox_check_mac(url)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({"verdict": "unknown", "observations": ["No URL"]}))
        sys.exit(0)
    print(json.dumps(sandbox_check_mac(sys.argv[1]), indent=2))