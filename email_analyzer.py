# ============================================================
# Cybersecurity Email Analyzer
# Reads Gmail → Analyzes threats → Reports to Splunk
# ============================================================

import imaplib          # Connects to Gmail via IMAP protocol
import email            # Parses raw email content
import os               # Reads environment variables
import re               # Regular expressions (for finding URLs)
import json             # Formats data as JSON for Splunk
import requests         # Makes HTTP calls to VirusTotal and Splunk
from email import policy
from email.parser import BytesParser
from bs4 import BeautifulSoup          # Extracts links from HTML emails
from dotenv import load_dotenv         # Reads our .env file
from datetime import datetime, timezone

# ── Load secrets from .env file ──────────────────────────────
load_dotenv()
EMAIL_USER   = os.getenv("EMAIL_USER")
EMAIL_PASS   = os.getenv("EMAIL_PASS")
VT_API_KEY   = os.getenv("VT_API_KEY")
SPLUNK_TOKEN = os.getenv("SPLUNK_TOKEN")
SPLUNK_URL   = os.getenv("SPLUNK_URL")


# ════════════════════════════════════════════════════════════
# FUNCTION 1: Connect to Gmail and fetch unread emails
# ════════════════════════════════════════════════════════════
def fetch_emails():
    """
    Logs into Gmail using IMAP and returns a list of raw emails.
    IMAP = Internet Message Access Protocol (how email clients read mail)
    """
    print("[*] Connecting to Gmail...")
    
    # Connect to Gmail's secure IMAP server
    mail = imaplib.IMAP4_SSL("imap.gmail.com")
    mail.login(EMAIL_USER, EMAIL_PASS)
    mail.select("inbox")   # Choose the inbox folder

    # Search for UNREAD emails only
    status, messages = mail.search(None, "UNSEEN")
    email_ids = messages[0].split()

    print(f"[*] Found {len(email_ids)} unread email(s)")

    raw_emails = []
    for eid in email_ids:
        # Fetch each email's full content
        _, msg_data = mail.fetch(eid, "(RFC822)")
        for response_part in msg_data:
            if isinstance(response_part, tuple):
                raw_emails.append(response_part[1])

    mail.logout()
    return raw_emails


# ════════════════════════════════════════════════════════════
# FUNCTION 2: Parse an email into readable parts
# ════════════════════════════════════════════════════════════
def parse_email(raw_email):
    """
    Takes raw email bytes and extracts:
    - Sender, Subject, Date
    - Body text (plain and HTML)
    - Attachments
    - URLs found in the body
    """
    msg = BytesParser(policy=policy.default).parsebytes(raw_email)

    parsed = {
        "from":        msg.get("From", ""),
        "to":          msg.get("To", ""),
        "subject":     msg.get("Subject", ""),
        "date":        msg.get("Date", ""),
        "body_text":   "",
        "body_html":   "",
        "attachments": [],
        "urls":        []
    }

    # Walk through all email parts (emails can have multiple sections)
    for part in msg.walk():
        content_type = part.get_content_type()
        disposition  = str(part.get("Content-Disposition", ""))

        # Extract plain text body
        if content_type == "text/plain" and "attachment" not in disposition:
            parsed["body_text"] += part.get_content()

        # Extract HTML body
        elif content_type == "text/html" and "attachment" not in disposition:
            html_content = part.get_content()
            parsed["body_html"] += html_content
            # Pull all links out of the HTML
            soup = BeautifulSoup(html_content, "html.parser")
            for a_tag in soup.find_all("a", href=True):
                url = a_tag["href"].strip()
                if url.startswith("http"):
                    parsed["urls"].append(url)

        # Detect attachments
        elif "attachment" in disposition:
            filename = part.get_filename()
            if filename:
                parsed["attachments"].append({
                    "filename": filename,
                    "content_type": content_type,
                    "data": part.get_payload(decode=True)  # Raw bytes
                })

    # Also find URLs in plain text using regex
    text_urls = re.findall(r'https?://[^\s<>"]+', parsed["body_text"])
    parsed["urls"].extend(text_urls)
    parsed["urls"] = list(set(parsed["urls"]))  # Remove duplicates

    return parsed


# ════════════════════════════════════════════════════════════
# FUNCTION 3: Check a URL against VirusTotal
# ════════════════════════════════════════════════════════════
def check_url_virustotal(url):
    """
    Submits a URL to VirusTotal API and returns threat results.
    VirusTotal checks the URL against 70+ security engines simultaneously.
    """
    headers = {"x-apikey": VT_API_KEY}
    
    # Step 1: Submit the URL for scanning
    submit_response = requests.post(
        "https://www.virustotal.com/api/v3/urls",
        headers=headers,
        data={"url": url}
    )

    if submit_response.status_code != 200:
        return {"url": url, "error": "Submission failed", "malicious": 0}

    # Get the analysis ID from the response
    analysis_id = submit_response.json()["data"]["id"]

    # Step 2: Retrieve the analysis results
    result_response = requests.get(
        f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
        headers=headers
    )

    if result_response.status_code != 200:
        return {"url": url, "error": "Analysis retrieval failed", "malicious": 0}

    stats = result_response.json()["data"]["attributes"]["stats"]

    return {
        "url":        url,
        "malicious":  stats.get("malicious", 0),    # How many engines flagged it
        "suspicious": stats.get("suspicious", 0),
        "harmless":   stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0)
    }


# ════════════════════════════════════════════════════════════
# FUNCTION 4: Check an attachment against VirusTotal
# ════════════════════════════════════════════════════════════
def check_attachment_virustotal(attachment):
    """
    Uploads a file attachment to VirusTotal for malware scanning.
    """
    headers = {"x-apikey": VT_API_KEY}
    filename = attachment["filename"]
    file_data = attachment["data"]

    if not file_data:
        return {"filename": filename, "error": "Empty file", "malicious": 0}

    # Upload the file to VirusTotal
    files = {"file": (filename, file_data)}
    response = requests.post(
        "https://www.virustotal.com/api/v3/files",
        headers=headers,
        files=files
    )

    if response.status_code != 200:
        return {"filename": filename, "error": "Upload failed", "malicious": 0}

    analysis_id = response.json()["data"]["id"]

    # Get scan results
    result = requests.get(
        f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
        headers=headers
    )
    stats = result.json()["data"]["attributes"]["stats"]

    return {
        "filename":   filename,
        "malicious":  stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless":   stats.get("harmless", 0)
    }


# ════════════════════════════════════════════════════════════
# FUNCTION 5: Check for phishing and spoofing indicators
# ════════════════════════════════════════════════════════════
def check_phishing_indicators(parsed_email):
    """
    Looks for red flags that suggest phishing or spoofing:
    - Mismatched sender domains
    - Urgent/threatening language
    - Suspicious keywords
    - Links that don't match their display text
    """
    indicators = []
    risk_score  = 0

    sender  = parsed_email["from"].lower()
    subject = parsed_email["subject"].lower()
    body    = parsed_email["body_text"].lower()

    # ── Check 1: Urgent/threatening language in subject ──
    urgent_words = [
        "urgent", "immediate", "account suspended", "verify now",
        "click here", "limited time", "act now", "warning",
        "your account", "confirm your", "unusual activity"
    ]
    for word in urgent_words:
        if word in subject or word in body:
            indicators.append(f"Phishing keyword detected: '{word}'")
            risk_score += 10

    # ── Check 2: Mismatched Reply-To vs From domain ──
    from_domain    = re.search(r'@([\w.-]+)', sender)
    reply_to_match = re.search(r'reply-to.*@([\w.-]+)', body)
    if from_domain and reply_to_match:
        if from_domain.group(1) != reply_to_match.group(1):
            indicators.append("Mismatched From/Reply-To domains (spoofing indicator)")
            risk_score += 30

    # ── Check 3: IP address used instead of domain name ──
    if re.search(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', body):
        indicators.append("URL with raw IP address (suspicious)")
        risk_score += 25

    # ── Check 4: Suspicious attachment types ──
    dangerous_extensions = [".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".msi"]
    for att in parsed_email["attachments"]:
        for ext in dangerous_extensions:
            if att["filename"].lower().endswith(ext):
                indicators.append(f"Dangerous attachment type: {att['filename']}")
                risk_score += 40

    # ── Check 5: Too many URLs for a simple email ──
    if len(parsed_email["urls"]) > 5:
        indicators.append(f"High number of URLs in email: {len(parsed_email['urls'])}")
        risk_score += 15

    # ── Determine overall risk level ──
    if risk_score >= 50:
        risk_level = "HIGH"
    elif risk_score >= 20:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "indicators":  indicators,
        "risk_score":  risk_score,
        "risk_level":  risk_level
    }


# ════════════════════════════════════════════════════════════
# FUNCTION 6: Send findings to Splunk
# ════════════════════════════════════════════════════════════
def send_to_splunk(event_data):
    """
    Sends a security event to Splunk via HEC.
    Fixed: uses http (not https), updated datetime, added timeout
    """
    headers = {
        "Authorization": f"Splunk {SPLUNK_TOKEN}",
        "Content-Type":  "application/json"
    }

    payload = {
        "time":       datetime.now(timezone.utc).timestamp(),  # Fixed deprecation
        "index":      "email_security",
        "sourcetype": "email_security",
        "source":     "python_email_analyzer",
        "event":      event_data
    }

    try:
        response = requests.post(
            SPLUNK_URL,
            headers=headers,
            data=json.dumps(payload),
            verify=False,
            timeout=10      # ← Added: stops hanging forever
        )
        if response.status_code == 200:
            print("[✓] Event sent to Splunk successfully")
        else:
            print(f"[!] Splunk error: {response.status_code} - {response.text}")

    except requests.exceptions.ConnectionError as e:
        print(f"[!] Cannot reach Splunk HEC.")
        print(f"    Check: Is Splunk running? Is HEC enabled?")
        print(f"    Detail: {e}")
    except requests.exceptions.Timeout:
        print("[!] Splunk timed out — is it still starting up?")
    except Exception as e:
        print(f"[!] Unexpected error: {e}")

# ════════════════════════════════════════════════════════════
# MAIN ORCHESTRATOR: Ties everything together
# ════════════════════════════════════════════════════════════
def analyze_emails():
    """
    Master function that:
    1. Fetches unread emails
    2. Parses each one
    3. Checks links and attachments with VirusTotal
    4. Evaluates phishing indicators
    5. Sends full report to Splunk
    """
    print("\n" + "="*55)
    print("   CYBERSECURITY EMAIL ANALYZER — STARTING")
    print("="*55 + "\n")

    raw_emails = fetch_emails()

    if not raw_emails:
        print("[*] No unread emails to process. Done.")
        return

    for index, raw_email in enumerate(raw_emails, start=1):
        print(f"\n--- Analyzing Email {index} of {len(raw_emails)} ---")

        # Step A: Parse the email
        parsed = parse_email(raw_email)
        print(f"  From:    {parsed['from']}")
        print(f"  Subject: {parsed['subject']}")

        # Step B: Check phishing indicators
        phishing = check_phishing_indicators(parsed)
        print(f"  Risk Level: {phishing['risk_level']} (Score: {phishing['risk_score']})")
        for indicator in phishing["indicators"]:
            print(f"  ⚠ {indicator}")

        # Step C: Check each URL with VirusTotal
        url_results = []
        for url in parsed["urls"][:5]:   # Limit to 5 URLs per email (API rate limits)
            print(f"  Checking URL: {url[:60]}...")
            result = check_url_virustotal(url)
            url_results.append(result)
            if result.get("malicious", 0) > 0:
                print(f"  🚨 MALICIOUS URL DETECTED! ({result['malicious']} engines flagged it)")

        # Step D: Check each attachment with VirusTotal
        attachment_results = []
        for att in parsed["attachments"]:
            print(f"  Checking attachment: {att['filename']}...")
            result = check_attachment_virustotal(att)
            attachment_results.append(result)
            if result.get("malicious", 0) > 0:
                print(f"  🚨 MALICIOUS FILE DETECTED: {att['filename']}")

        # Step E: Build the full security report
        security_report = {
            "email_from":           parsed["from"],
            "email_to":             parsed["to"],
            "email_subject":        parsed["subject"],
            "email_date":           parsed["date"],
            "phishing_risk_level":  phishing["risk_level"],
            "phishing_risk_score":  phishing["risk_score"],
            "phishing_indicators":  phishing["indicators"],
            "url_scan_results":     url_results,
            "attachment_results":   attachment_results,
            "total_urls_found":     len(parsed["urls"]),
            "total_attachments":    len(parsed["attachments"]),
            "analyzer_version":     "1.0"
        }

        # Step F: Send report to Splunk
        send_to_splunk(security_report)

    print("\n[✓] All emails analyzed. Check Splunk for full reports.")


# ── Entry point ───────────────────────────────────────────────
if __name__ == "__main__":
    analyze_emails()