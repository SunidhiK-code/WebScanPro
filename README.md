# WebScanPro

Automated web application security testing tool.

## Overview

WebScanPro scans web applications to detect common security vulnerabilities including SQL Injection, Cross-Site Scripting (XSS), authentication issues, and access control flaws.

## Features

- **Web Crawler** - Automatically discovers pages and forms
- **SQL Injection Scanner** - Detects database injection vulnerabilities
- **XSS Scanner** - Identifies cross-site scripting issues
- **Authentication Tester** - Checks for weak credentials and session security
- **IDOR Tester** - Finds unauthorized data access vulnerabilities
- **Report Generator** - Creates formatted HTML security reports

## Technology Stack

- Python 3.x
- Requests library
- BeautifulSoup4
- CSV module

## Installation

Install required dependencies:
```bash
pip install requests beautifulsoup4
```

## Usage

Run complete security scan:
```bash
python main.py
```

Enter target URL when prompted (example: `http://localhost:80`)

View results in generated `security_report.html` file.

## Project Structure
```
WebScanPro/
├── main.py                      # Main integration script
├── docker-compose.yml           # Docker setup for DVWA & Juice Shop
├── WebCrawler.py                # Web crawling module
├── SQL_Injection_Tester.py      # SQL injection testing
├── XSS_Scanner.py               # XSS vulnerability scanner
├── Auth_Session_Tester.py       # Authentication testing
├── IDOR_Tester.py               # Access control testing
├── report_generator.py          # Report generation
└── README.md                    # Documentation
```

## Testing Environment

Designed for testing on intentionally vulnerable applications:
- DVWA (Damn Vulnerable Web Application)
- OWASP Juice Shop
- bWAPP

## Output Files

After scanning, the following files are generated:
- `security_report.html` - Main HTML report
- `webscanpro_results.json` - Complete results in JSON format
- `crawler_pages.csv` - Discovered pages list
- `crawler_forms.csv` - Discovered forms details
- `sql_results.csv` - SQL injection findings
- `xss_results.csv` - XSS findings
- `auth_results.csv` - Authentication issues
- `idor_results.csv` - IDOR findings

## Vulnerability Detection

### SQL Injection
- Error-based detection
- Boolean-based detection
- Time-based blind SQL injection

### Cross-Site Scripting (XSS)
- Reflected XSS detection
- Payload reflection analysis
- Multiple attack vectors

### Authentication Issues
- Weak credential testing
- Cookie security analysis
- Brute-force protection testing

### Access Control (IDOR)
- Unauthorized data access
- Parameter manipulation
- Horizontal privilege escalation

## Disclaimer

**For Educational Use Only**

This tool is intended for authorized security testing and educational purposes only. Only use on applications you own or have explicit permission to test. Unauthorized security testing is illegal.

## License

Educational project for learning web application security concepts.