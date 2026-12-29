# Vanguard: Appliance Post-Exploit & Credential Hunter

## Overview
Vanguard is a production-grade detection and triage tool focused on legacy but high-impact appliance vulnerabilities often targeted by state-sponsored actors and ransomware groups. It specifically targets:

- **CVE-2020-29583**: Unauthorized access via hard-coded Zyxel credentials (`zyfwp`).
- **CVE-2019-8394 / CVE-2020-10189**: Unauthorized file uploads and webshell deployment in Zoho ManageEngine products.

## Features
- **Log Correlation**: Scans syslog and application logs for specific exploitation strings.
- **Artifact Detection**: Identifies suspicious JSP/WAR files in webroots.
- **Credential Auditing**: Flags authentication events involving known hard-coded accounts.
- **Multi-Format Reporting**: Generates JSON and Markdown reports for IR documentation.

## Setup
1. Install dependencies: `pip install -r requirements.txt`
2. Configure `config.yaml` with your log paths and target patterns.
3. Run: `python src/cli.py scan --path /var/log/appliances/`

## Usage
```bash
# Scan a directory of logs
python src/cli.py scan --path ./data/logs/ --output report.json

# Run a live check on a specific target (requires SSH/Log access)
python src/cli.py audit --target 192.168.1.50
```