import json, csv
from datetime import datetime

# Import modules
from WebCrawler import run_crawler, save_results as save_crawler_results
from SQL_Injection_Tester import run_sql_test, load_forms_from_csv
from XSS_Scanner import run_xss_test
from Auth_Session_Tester import AuthTester
from IDOR_Tester import run_idor_test
from report_generator import generate_report

print()
print("="*60)
print("           WebScanPro - Security Testing Tool")
print("="*60)
print()

def load_pages_from_csv():
    """Load pages from crawler CSV"""
    pages = []
    try:
        with open("crawler_pages.csv", newline='') as f:
            reader = csv.DictReader(f)
            for row in reader:
                pages.append(row['Page'])
    except:
        pass
    return pages

def main():
    # Get target URL
    target = input("Enter target URL (default: http://localhost:80): ").strip()
    if not target:
        target = "http://localhost:80"
    
    print()
    print(f"[*] Target: {target}")
    print()
    
    # Week 2: Crawl
    print("[*] Running Web Crawler...")
    crawl_data = run_crawler(target)
    save_crawler_results(crawl_data)
    print(f"[+] Crawled {len(crawl_data['pages'])} pages, {len(crawl_data['forms'])} forms")
    
    # Load forms from CSV for testing
    forms = load_forms_from_csv("crawler_forms.csv")
    pages = load_pages_from_csv()
    
    # Week 3: SQL Injection
    print()
    print("[*] Testing SQL Injection vulnerabilities...")
    sql_vulns = run_sql_test(forms)
    print(f"[+] Found {len(sql_vulns)} SQL Injection vulnerabilities")
    
    # Week 4: XSS
    print()
    print("[*] Testing XSS vulnerabilities...")
    xss_vulns = run_xss_test(forms)
    print(f"[+] Found {len(xss_vulns)} XSS vulnerabilities")
    
    # Week 5: Authentication
    print()
    print("[*] Testing Authentication & Session security...")
    auth_tester = AuthTester(forms)
    auth_vulns = auth_tester.test_all()
    auth_tester.save_results()
    print(f"[+] Found {len(auth_vulns)} Authentication vulnerabilities")
    
    # Week 6: IDOR
    print()
    print("[*] Testing IDOR / Access Control...")
    idor_vulns = run_idor_test(pages)
    print(f"[+] Found {len(idor_vulns)} IDOR vulnerabilities")
    
    # Combine all vulnerabilities
    all_vulns = sql_vulns + xss_vulns + auth_vulns + idor_vulns
    
    # Week 7: Generate Report
    print()
    print("[*] Generating Security Report...")
    generate_report(target, all_vulns)
    
    # Calculate summary
    high = sum(1 for v in all_vulns if v.get('severity') == 'High')
    medium = sum(1 for v in all_vulns if v.get('severity') == 'Medium')
    low = sum(1 for v in all_vulns if v.get('severity') == 'Low')
    
    # Save combined JSON
    print()
    print("[*] Saving combined results...")
    
    combined_results = {
        "scan_info": {
            "target": target,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool": "WebScanPro v1.0"
        },
        "crawl_summary": {
            "pages_crawled": len(crawl_data['pages']),
            "forms_found": len(crawl_data['forms'])
        },
        "vulnerabilities": {
            "sql_injection": sql_vulns,
            "xss": xss_vulns,
            "authentication": auth_vulns,
            "idor": idor_vulns
        },
        "summary": {
            "total_vulnerabilities": len(all_vulns),
            "by_severity": {
                "high": high,
                "medium": medium,
                "low": low
            },
            "by_type": {
                "sql_injection": len(sql_vulns),
                "xss": len(xss_vulns),
                "authentication": len(auth_vulns),
                "idor": len(idor_vulns)
            }
        }
    }
    
    with open('webscanpro_results.json', 'w', encoding='utf-8') as f:
        json.dump(combined_results, f, indent=2)
    
    print("[+] Combined results saved: webscanpro_results.json")
    
    print()
    print("="*60)
    print("                 SCAN COMPLETE!")
    print("="*60)
    print()
    print(f"Total Vulnerabilities Found: {len(all_vulns)}")
    print(f"  High:   {high}")
    print(f"  Medium: {medium}")
    print(f"  Low:    {low}")
    print()
    print("Generated Files:")
    print("  - security_report.html")
    print("  - webscanpro_results.json")
    print("  - crawler_pages.csv, crawler_forms.csv")
    print("  - sql_results.csv, xss_results.csv")
    print("  - auth_results.csv, idor_results.csv")
    print()
    print("="*60)
    print()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user")
    except Exception as e:
        print(f"\n[!] Error: {e}")
        import traceback
        traceback.print_exc()