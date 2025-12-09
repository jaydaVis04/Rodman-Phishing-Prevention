import google.generativeai as genai
import os

def gemini(url: str) -> str:
    # Directory containing this script: /rodman/src/databse_lookup
    here = os.path.dirname(__file__)
    # Go up two levels to /rodman
    project_root = os.path.abspath(os.path.join(here, '..', '..', '..'))
    # Build path to the /secret/gc_api_key.txt
    secret_path = os.path.join(project_root, 'secrets', 'gemini_api_key.txt')
    # Get key from file
    API_KEY = open(secret_path).read()
    # Set API key and gemini model
    genai.configure(api_key=API_KEY)
    model = genai.GenerativeModel("gemini-2.5-flash")
    # Prompt for detecting hard to detect text attacks in urls
    prompt = f"""
        You are a cybersecurity classifier that evaluates a single URL and determines if it shows any signs of a deceptive naming attack.

        Your task: decide if the URL likely represents typosquatting, combosquatting, homoglyph abuse, or another text-based impersonation trick.

        Return exactly one of these outputs:
        attack detected
        clean

        No punctuation, JSON, or explanations.

        ---

        ## Classification Rules

        ### 1. Typosquatting
        Detect small, intentional edits to well-known words or brands:
        - Misspelled variants (gooogle.com, gogle.net)
        - Missing, duplicated, or swapped letters (exampel.com, amazzon.com)
        - Numeric or symbol substitutions (paypa1.com, 0penai.com)
        - Unicode or Punycode use (domains beginning with xn--)
        - Homoglyphs (Cyrillic “а” for Latin “a”, rn for m, etc.)

        ### 2. Combosquatting
        Detect brand + extra-word combinations that suggest phishing or credential harvesting:
        - paypal-login.net  
        - amazon-verify.io  
        - microsoft-secure-update.com  
        - apple-account-reset.app  
        - mybank-support.org  

        Keyword triggers include: login, verify, secure, account, support, update, auth, connect, portal, billing, reset, client, wallet, pay, signin, credentials.

        ### 3. Subdomain or Path Tricks
        Flag if a brand name appears inside subdomains or deep paths:
        - google.verify-account.app  
        - secure-login.paypal.com.fake.io  
        - example.com/microsoft/auth  
        - login-facebook.securityportal.net  

        ### 4. Visual or Structural Deception
        Identify:
        - Extra hyphens or dots creating fake hierarchy (pay-pal.com, amazon-secure-signin.co)
        - Long random token tails (paypal-verify-update-now-auth.info)
        - Suspicious or uncommon TLDs often used for abuse (.xyz, .top, .zip, .mov, .click, .rest)

        ### 5. Clean Indicators
        If the URL looks like a normal, coherent domain with no deceptive edits, no misleading subdomains or paths, and a reasonable TLD, return **clean**.

        ---

        ## Examples

        | URL | Expected |
        |-----|-----------|
        | http://gooogle.com | attack detected |
        | https://paypal-login.net | attack detected |
        | https://secure-microsoftverify.com | attack detected |
        | https://openai.com | clean |
        | https://news.bbc.co.uk | clean |
        | http://xn--pple-43d.com | attack detected |
        | https://update-facebook-support.io | attack detected |
        | https://apple.com | clean |
        | https://amazon-auth-portal.info | attack detected |
        | https://shopify.biz | clean |
        | https://mybank.verify-account.com | attack detected |
        | https://datahub.io | clean |
        | https://instagram-reset-password.click | attack detected |
        | https://github.com | clean |

        ---

        **Return format:**  
        attack detected  
        or  
        clean  

        Now classify this URL:  
        {url}
    """
    # Get resp and return it
    response = model.generate_content(prompt)
    return response.text