# ACRTS – Adaptive Cyber Resilience and Automated Threat Neutralization System

A lightweight Python log analytics and threat detection tool that normalizes multi-source logs, detects 7 attack patterns (including low-frequency behavioral scanning), maps alerts to MITRE ATT&CK, and exports PDF audit reports from a Streamlit dashboard.

---

## Overview
Traditional log monitors focus on sudden traffic spikes and often miss slow, low-volume scanning. **ACRTS** combines log normalization, signature rules, behavioral URL-diversity detection, MITRE ATT&CK mapping, 0–100 risk scoring, and automated PDF audit reporting in a single Python workflow.

---

## Core Capabilities
1. **Log Normalization:** Parses Windows, Linux, and Apache logs into a unified SQLite database.
2. **Behavioral & Signature Detection:** Flags 6 classic attacks plus **Reconnaissance Whisper**, which spots IPs probing >15 unique URLs with ≤2 hits per URL.
3. **MITRE ATT&CK Tagging:** Maps every alert to its Technique ID and Tactic.
4. **Risk Scoring:** Prioritizes incidents on a 0–100 scale based on severity and context.
5. **Audit Reporting:** Displays live analytics in Streamlit and generates PDF reports via `fpdf2`.

---

## Detected Attack Patterns (MITRE ATT&CK)
* **Reconnaissance Whisper (`T1595` — Reconnaissance):** High URL diversity (>15 unique endpoints) with low repetition (≤2 requests per URL).
* **Brute Force (`T1110` — Credential Access):** Repeated failed login attempts per IP within a short window.
* **RDP Tunneling (`T1021.001` — Lateral Movement):** Suspicious remote desktop tunneling session behavior.
* **SQL Injection (`T1190` — Initial Access):** Malicious SQL patterns inside HTTP request parameters.
* **Port Scanning (`T1046` — Discovery):** Rapid connection probes across multiple ports from one source.
* **Privilege Escalation (`T1068` — Privilege Escalation):** Unauthorized privilege elevation events in system logs.
* **C2C Activity (`T1071` — Command and Control):** Outbound command-and-control beaconing patterns.

---

## Tech Stack
* **Core:** Python 3, SQLite
* **UI & Charts:** Streamlit, pandas, Altair
* **Reporting:** `fpdf2`

---

## Quick Start

1. **Clone and enter the project folder:**
   ```bash
   git clone https://github.com
   cd ACRTS
   ```

2. **Set up a virtual environment and install packages:**
   ```bash
   python -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Run log detection and launch the dashboard:**
   ```bash
   python main.py
   streamlit run dashboard.py
   ```

---

## Contact
* **GitHub:** [JahnaviSingh-37](https://github.com)
