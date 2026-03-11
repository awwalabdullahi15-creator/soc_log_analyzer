# Python SOC Log Analyzer

A lightweight Security Operations Center (SOC) log analysis tool written in Python that parses authentication logs, detects suspicious activity, and generates security alerts.

This project simulates how security analysts monitor logs to identify brute-force attacks, privileged account targeting, and abnormal activity patterns.

---

## Features

- Parses authentication log files
- Detects brute-force login attempts
- Identifies failed login attempts targeting privileged accounts
- Detects possible scanning or excessive activity from a single IP
- Generates severity-based security alerts
- Produces a summary report of analyzed events

---

## Detection Rules

The analyzer currently implements three security detection rules.

### 1. Brute Force Login Detection

Flags IP addresses with multiple failed login attempts within a configurable time window.

Example alert:

[MEDIUM] Brute-force suspicion: 192.168.1.10 had 4 failed login attempts within 5 minutes.

---

### 2. Privileged Account Targeting

Detects repeated failed login attempts against privileged accounts such as:

- admin
- root
- administrator

Example alert:

[HIGH] Privileged account targeting: 203.0.113.50 made 2 failed login attempts against admin/root-level accounts within 5 minutes.

---

### 3. Possible Scanning Activity

Identifies excessive activity from a single IP within a short time window, which may indicate automated scanning.

Example alert:

[MEDIUM] Possible scanning activity: 198.51.100.25 generated 6 events within 1 minute.

---

## Project Structure

soc-log-analyzer

analyzer.py        # Main log analysis engine  
sample_logs.txt    # Example log file used for testing  
alerts.txt         # Generated alert output  
README.md

---

## Example Log Format

The analyzer expects logs formatted as:

timestamp, ip_address, event_type, username

Example:

2026-03-10 10:15:23, 192.168.1.10, LOGIN_FAIL, user1  
2026-03-10 10:17:02, 10.0.0.5, LOGIN_SUCCESS, admin  
2026-03-10 10:20:00, 203.0.113.50, LOGIN_FAIL, admin  

---

## How to Run the Project

### 1. Clone the repository

git clone https://github.com/yourusername/soc-log-analyzer.git

### 2. Navigate into the project folder

cd soc-log-analyzer

### 3. Run the analyzer

python3 analyzer.py

---

## Example Output

Suspicious activity found:

[MEDIUM] Brute-force suspicion: 192.168.1.10 had 4 failed login attempts within 5 minutes.  
[HIGH] Privileged account targeting: 203.0.113.50 made 2 failed login attempts against admin/root-level accounts within 5 minutes.  
[MEDIUM] Possible scanning activity: 198.51.100.25 generated 6 events within 1 minute.  

--- SOC Log Analysis Summary ---

Total log entries analyzed: 14  
Total failed login events: 12  
Unique IPs with failed logins: 4  
Total alerts generated: 4  

---

## Technologies Used

- Python 3
- datetime module for timestamp analysis
- collections module for log aggregation
- File-based log parsing

---

## Possible Future Improvements

- IP reputation checking
- GeoIP analysis
- Real-time log monitoring
- Email or Slack alerting
- Integration with SIEM tools
- Support for multiple log formats

---

## Author

Awwal Abdullahi  
Computer Science Student | Cybersecurity Enthusiast

---

## License

This project is for educational and demonstration purposes.
