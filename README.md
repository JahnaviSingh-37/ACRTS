ACRTS – Adaptive Cyber Resilience and Automated Threat Neutralization System

A lightweight Python threat detection, risk scoring, and automated audit reporting framework that normalizes multi-source system logs, detects 7 attack patterns (including low-frequency behavioral reconnaissance), maps incidents to MITRE ATT&CK, and visualizes findings in a Streamlit dashboard.

About This Project

Modern systems generate massive volumes of logs across different formats, making manual review slow and prone to missed threats. Traditional rule-based tools focus heavily on high-frequency spikes (such as brute-force bursts) and often miss slow, stealthy scanning that stays below rate limits.
ACRTS combines multi-source log normalization, signature-based rules, behavioral URL-diversity detection, MITRE ATT&CK enrichment, calibrated risk scoring, and automated PDF audit reporting inside a lightweight, single-machine Python pipeline.

What It Does

1. Multi-Source Log Ingestion & Normalization: Parses Windows Event logs, Linux SSH authentication logs, and Apache access logs into a unified SQLite schema.
2. Rule-Based & Behavioral Detection: Detects 6 classic high-impact attacks alongside Reconnaissance Whisper, a behavioral module that flags IPs probing a high number of unique endpoints (>15 URLs) with low repetition (≤2 requests per URL).
3. MITRE ATT&CK Enrichment: Automatically tags every alert with its corresponding MITRE ATT&CK Technique ID and Tactic.
4. Dynamic Risk Scoring: Calculates a 0–100 risk score based on attack severity, frequency, and time-of-day context so analysts can prioritize critical alerts first.
5. Automated Response & Audit Reporting: Stores incidents in SQLite, simulates containment actions, displays live metrics in a Streamlit dashboard, and generates ready-to-share PDF audit reports via fpdf2.

MITRE ATT&CK Mapping


Attack Pattern	MITRE ID	Tactic	Detection Approach
Reconnaissance Whisper
	T1595	Reconnaissance	Behavioral URL diversity & low repetition over sliding window
Brute Force
	T1110	Credential Access	Failed login threshold per IP over time window
RDP Tunneling
	T1021.001	Lateral Movement	Anomalous remote access / tunneling session patterns
SQL Injection
	T1190	Initial Access	Regex pattern matching on malicious HTTP query parameters
Port Scanning
	T1046	Discovery	Rapid multi-port connection attempts from a single source
Privilege Escalation
	T1068	Privilege Escalation	Unauthorized privilege elevation events in system logs
C2C Activity
	T1071	Command and Control	Suspicious outbound beaconing and process chains

MITRE ATT&CK MappingExport to Sheets

Key Features

• Unified Log Pipeline: Normalizes heterogeneous Windows, Linux, and Apache log formats into structured SQLite tables.
• 7-Vector Threat Detection: Catches both high-volume attacks and stealthy low-frequency reconnaissance (Reconnaissance Whisper).
• Standardized Audit Classification: Maps every incident to MITRE ATT&CK tactics and techniques.
• Context-Aware Risk Prioritization: Scores alerts from 0 to 100 to separate critical threats from low-risk noise.
• Interactive SOC & Compliance Dashboard: Built with Streamlit, pandas, and Altair with one-click PDF audit report downloads.

Tech Stack

• Language: Python 3
• Database: SQLite
• Dashboard & Charts: Streamlit, pandas, Altair
• Audit Reporting: fpdf2

Project Structure

Show Code
Download diagram SVG

Installation & Running

1. Clone the repository:bash
git clone https://github.com/JahnaviSingh-37/ACRTS.git
cd ACRTS
Use code with caution.
2. Create and activate a virtual environment (recommended):bash
python -m venv .venv
source .venv/bin/activate   # On Windows: .venv\Scripts\activate
Use code with caution.
3. Install dependencies:bash
pip install -r requirements.txt
Use code with caution.
4. Run the detection engine:bash
python main.py
Use code with caution.
(Select option 4 to scan all sample logs across Windows, Linux, and Apache).
5. Launch the Streamlit dashboard:bash
streamlit run dashboard.py
Use code with caution.
(Use the export button inside the dashboard to generate a PDF audit report of detected incidents).

Future Improvements

• Enrich source IP alerts with GeoIP and ASN reputation context.
• Add DNS query log ingestion and additional web application attack signatures.
• Integrate webhook/email alerting for high-severity incidents.

Contact

• GitHub: JahnaviSingh-37
