import requests, time, csv, urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

TEST_IDS = ['1', '2', '3', '5', '10', '100', '999']

class IDORTester:
    def __init__(self, pages):
        self.pages = pages
        self.vulnerabilities = []

    def test_url(self, url):
        if '?' not in url:
            return

        id_params = ['id','user','account','uid','userid','user_id','file','document']
        if not any(f"{p}=" in url.lower() for p in id_params):
            return

        try:
            original = requests.get(url, timeout=5, verify=False)
            if original.status_code != 200:
                return
            original_len = len(original.text)

            for test_id in TEST_IDS:
                modified_url = url
                for param in id_params:
                    param_lower = f"{param}="
                    if param_lower in url.lower():
                        idx = url.lower().index(param_lower)
                        before = url[:idx+len(param)]
                        after = url[idx+len(param):]
                        if '&' in after:
                            rest = after[after.index('&'):]
                        else:
                            rest = ''
                        modified_url = before + "=" + test_id + rest
                        break

                if modified_url == url:
                    continue

                try:
                    response = requests.get(modified_url, timeout=5, verify=False)
                    if response.status_code == 200:
                        response_len = len(response.text)
                        if abs(response_len - original_len) > 200:
                            if "error" not in response.text.lower()[:500]:
                                print(f"  IDOR: {url} accessible with ID={test_id} [High]")
                                self.vulnerabilities.append({
                                    'type': 'IDOR / Access Control',
                                    'url': url,
                                    'parameter': f'ID={test_id}',
                                    'severity': 'High'
                                })
                                break
                except:
                    pass
                time.sleep(0.3)
        except:
            pass

    def test_all(self):
        tested = set()
        for page in self.pages:
            base_url = page.split('?')[0] if '?' in page else page
            if base_url not in tested:
                tested.add(base_url)
                print(f"\nPage: {page}")
                before = len(self.vulnerabilities)
                self.test_url(page)
                if len(self.vulnerabilities) == before:
                    print("  No IDOR issues found")
        return self.vulnerabilities

    def save_results(self):
        with open("idor_results.csv","w",newline='') as f:
            writer = csv.DictWriter(f, fieldnames=['type','url','parameter','severity'])
            writer.writeheader()
            writer.writerows(self.vulnerabilities)
            writer.writerow({
                'type':'Summary',
                'url':f"{len(self.pages)} pages tested",
                'parameter':f"{len(self.vulnerabilities)} issues found",
                'severity':'-'
            })
        print("Results saved to idor_results.csv")

def run_idor_test(pages):
    if not pages:
        return []
    tester = IDORTester(pages)
    vulns = tester.test_all()
    tester.save_results()
    return vulns

if __name__ == "__main__":
    print("[*] IDOR testing...")
    # Example: load pages from crawler_pages.csv
    pages = []
    with open("crawler_pages.csv", newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            pages.append(row['Page'])
    print(f"Pages loaded: {len(pages)}")
    vulnerabilities = run_idor_test(pages)
    print(f"Testing completed. Issues found: {len(vulnerabilities)}")