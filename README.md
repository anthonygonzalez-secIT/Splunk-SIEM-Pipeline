# Splunk SSH Brute Force Detection Pipeline

## What This Is
A home lab SIEM pipeline built on Linux Mint using Splunk Enterprise.
Detects SSH brute force attacks in real time and automatically generates
structured incident reports via a Python webhook server.

## How It Works
1. Splunk ingests Linux system logs (auth.log, syslog)
2. Custom SPL detection rule identifies SSH brute force patterns
3. Alert fires a webhook when 5+ failed logins detected from one IP
4. Python Flask server receives the webhook and generates an incident report

## Tech Stack
- Splunk Enterprise (free tier)
- Python 3 + Flask
- Linux Mint / Ubuntu
- Bash

## Skills Demonstrated
- SIEM configuration and log ingestion
- SPL detection rule writing
- Python REST API development
- Webhook integration
- Linux security and log analysis
