import os
import re
import base64
import pickle
import sys

from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from google.auth.transport.requests import Request
from googleapiclient.discovery import build

# -----------------------------------------------------------
# PATH SETUP SO WE CAN IMPORT THE BACKEND
# -----------------------------------------------------------
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# Import the phishing detection engine
from backend.src.parallel_func.parallel import is_url_safe

SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]


# -----------------------------------------------------------
# GMAIL AUTHENTICATION
# -----------------------------------------------------------
def get_gmail_service():
    """Authenticate and return a Gmail API service object."""
    creds = None
    secrets_dir = os.path.join(PROJECT_ROOT, "secrets")
    os.makedirs(secrets_dir, exist_ok=True)

    token_path = os.path.join(secrets_dir, "gmail_token.pickle")
    credentials_path = os.path.join(secrets_dir, "gmail_credentials.json")

    if os.path.exists(token_path):
        with open(token_path, "rb") as token:
            creds = pickle.load(token)

    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file(
                credentials_path, SCOPES
            )
            creds = flow.run_local_server(port=5050)

        with open(token_path, "wb") as token:
            pickle.dump(creds, token)

    return build("gmail", "v1", credentials=creds)


# -----------------------------------------------------------
# EMAIL PROCESSING HELPERS
# -----------------------------------------------------------
def extract_urls(text: str):
    """Extract and return a list of URLs from a text string."""
    if not text:
        return []

    urls = re.findall(r"https?://[^\s<>{}|\\^`\"'\[\]]+", text, re.IGNORECASE)
    cleaned = [re.sub(r"[.,;:!?)\]]+$", "", url) for url in urls]
    return list(set(cleaned))


def get_email_content(service, message_id: str):
    """Retrieve the subject and body text of an email."""
    try:
        msg = service.users().messages().get(
            userId="me", id=message_id, format="full"
        ).execute()

        # Extract subject
        headers = msg.get("payload", {}).get("headers", [])
        subject = next(
            (h["value"] for h in headers if h.get("name") == "Subject"),
            "No Subject"
        )

        # Extract body recursively (handles multipart)
        def walk_payload(payload):
            text = ""
            if "parts" in payload:
                for part in payload["parts"]:
                    text += walk_payload(part)
            else:
                data = payload.get("body", {}).get("data")
                if data:
                    decoded = base64.urlsafe_b64decode(data).decode(
                        "utf-8", errors="ignore"
                    )
                    text += decoded
            return text

        body = walk_payload(msg.get("payload", {}))
        return subject, body

    except Exception as e:
        print("[get_email_content] Error:", e)
        return "Error", ""


# -----------------------------------------------------------
# BACKEND INTEGRATION
# -----------------------------------------------------------
def email_link(url: str) -> bool:
    """Check if a URL is safe using the phishing detection backend."""
    try:
        print("  Scanning URL:", url)
        safe = is_url_safe(url)
        print("  Result:", "CLEAN" if safe else "NOT CLEAN")
        return safe
    except Exception as e:
        print("[email_link] Error:", e)
        return False


def move_email(service, message_id: str, to_spam: bool):
    """Move an email into SPAM or INBOX."""
    try:
        if to_spam:
            body = {"addLabelIds": ["SPAM"], "removeLabelIds": ["INBOX"]}
        else:
            body = {"addLabelIds": ["INBOX"], "removeLabelIds": ["SPAM"]}

        service.users().messages().modify(
            userId="me", id=message_id, body=body
        ).execute()
        print("Email moved to", "SPAM" if to_spam else "INBOX")
    except Exception as e:
        print("[move_email] Error:", e)


# -----------------------------------------------------------
# MAIN EMAIL PROCESSING PIPELINE
# -----------------------------------------------------------
def process_email(message_id: str):
    """Process a single Gmail email: extract URLs, classify, move."""
    print("\n============================================================")
    print("Processing message:", message_id)
    print("============================================================")

    service = get_gmail_service()
    subject, body = get_email_content(service, message_id)
    print("Subject:", subject)

    urls = extract_urls(body)

    if not urls:
        print("No URLs found. Keeping email in INBOX.")
        move_email(service, message_id, to_spam=False)
        print("============================================================\n")
        return

    print("Extracted URLs:")
    for url in urls:
        print(" -", url)

    malicious_urls = [url for url in urls if not email_link(url)]

    if malicious_urls:
        print("\nMalicious URLs detected. Moving email to SPAM.")
        for url in malicious_urls:
            print(" -", url)
        move_email(service, message_id, to_spam=True)
    else:
        print("\nAll URLs clean. Keeping email in INBOX.")
        move_email(service, message_id, to_spam=False)

    print("============================================================\n")


# -----------------------------------------------------------
# TEST HELPERS
# -----------------------------------------------------------
def test_specific_email(message_id: str):
    """Process a specific Gmail message by ID."""
    process_email(message_id)


def test_recent_emails(max_results: int = 5):
    """Process the most recent N emails in INBOX."""
    service = get_gmail_service()
    results = (
        service.users()
        .messages()
        .list(userId="me", maxResults=max_results, labelIds=["INBOX"])
        .execute()
    )

    messages = results.get("messages", [])
    if not messages:
        print("No emails found.")
        return

    print("Processing", len(messages), "emails.")
    for msg in messages:
        process_email(msg["id"])


# -----------------------------------------------------------
# MAIN EXECUTION
# -----------------------------------------------------------
if __name__ == "__main__":
    test_recent_emails(max_results=5)
