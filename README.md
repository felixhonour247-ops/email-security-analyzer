# Cybersecurity Email Analyzer

Automated email threat detection pipeline built with Python, VirusTotal and Splunk SIEM.

## What It Does
- Connects to Gmail inbox via secure IMAP
- Checks URLs and attachments against VirusTotal (70+ engines)
- Scores emails for phishing and spoofing indicators
- Sends threat reports to Splunk via HTTP Event Collector
- Triggers alerts when HIGH risk emails are detected

## Author
Felix Osumili | SOC Analyst in Training | ISC2 CC Certified
GitHub: github.com/felixhonour247-ops
