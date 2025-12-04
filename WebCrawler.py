import requests, time, csv
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urldefrag

class CrawlerEngine:
    def __init__(self, base_url, max_pages=100):
        self.base = base_url.rstrip('/')
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': 'Mozilla/5.0'})
        self.max_pages = max_pages
        self.visited = set()
        self.queue = [self.base]
        self.pages = []
        self.forms = []

    def is_same_domain(self, url):
        return urlparse(self.base).netloc == urlparse(url).netloc

    def normalize_url(self, url):
        return urldefrag(url)[0].rstrip('/')

    def auto_login(self):
        try:
            login_url = urljoin(self.base, "/login.php")
            r = self.session.get(login_url, timeout=10)
            soup = BeautifulSoup(r.text, 'html.parser')
            token = soup.find('input', {'name': 'user_token'})
            user_token = token['value'] if token else ''

            payload = {
                'username': 'admin',
                'password': 'password',
                'Login': 'Login',
                'user_token': user_token
            }

            resp = self.session.post(login_url, data=payload)
            if "Logout" in resp.text:
                print("[+] Login successful")
                return True
            else:
                print("[!] Login failed")
                return False
        except Exception as e:
            print(f"[!] Login error: {e}")
            return False

    def extract_links(self, html, base_url):
        soup = BeautifulSoup(html, 'html.parser')
        return [urljoin(base_url, a['href']) for a in soup.find_all('a', href=True)]

    def extract_forms(self, html, url):
        soup = BeautifulSoup(html, 'html.parser')
        forms = []
        for form in soup.find_all('form'):
            inputs = []
            for inp in form.find_all(['input', 'textarea', 'select']):
                name = inp.get('name', '')
                if name:
                    inputs.append({
                        'name': name,
                        'type': inp.get('type', 'text')
                    })
            if inputs:
                action = form.get('action', '') or url
                forms.append({
                    'url': url,
                    'action': urljoin(url, action),
                    'method': form.get('method', 'GET').upper(),
                    'inputs': inputs
                })
        return forms

    def crawl(self):
        while self.queue and len(self.visited) < self.max_pages:
            url = self.normalize_url(self.queue.pop(0))
            if url in self.visited or not self.is_same_domain(url):
                continue

            try:
                r = self.session.get(url, timeout=10, allow_redirects=True)
                if r.status_code != 200:
                    self.visited.add(url)
                    continue
                html = r.text
            except Exception as e:
                print(f"[!] Error fetching {url}: {e}")
                self.visited.add(url)
                continue

            self.pages.append(url)
            self.forms.extend(self.extract_forms(html, url))

            for l in self.extract_links(html, url):
                l = self.normalize_url(l)
                if l not in self.visited and l not in self.queue and self.is_same_domain(l):
                    self.queue.append(l)

            self.visited.add(url)
            time.sleep(0.5)

        return {"pages": self.pages, "forms": self.forms}

def run_crawler(target_url):
    crawler = CrawlerEngine(target_url, max_pages=100)
    crawler.auto_login()
    return crawler.crawl()

def save_results(result):
    with open("crawler_pages.csv", "w", newline='') as f:
        writer = csv.writer(f)
        writer.writerow(["Page"])
        for p in result['pages']:
            writer.writerow([p])

    with open("crawler_forms.csv", "w", newline='') as f:
        writer = csv.writer(f)
        writer.writerow(["Page","Action","Method","Inputs"])
        for form in result['forms']:
            inputs = ", ".join([f"{inp['name']}({inp['type']})" for inp in form['inputs']])
            writer.writerow([form['url'], form['action'], form['method'], inputs])

    print("Results saved to crawler_pages.csv and crawler_forms.csv")

if __name__ == "__main__":
    print("\n[*] Starting Web Crawler...")
    target = input("Enter URL (default: http://localhost:80): ").strip() or "http://localhost:80"
    result = run_crawler(target)

    print(f"\n[+] Crawled {len(result['pages'])} pages")
    print(f"[+] Found {len(result['forms'])} forms\n")

    print("--- Pages ---")
    for i, p in enumerate(result['pages'], 1):
        print(f"{i}. {p}")

    print("\n--- Forms ---")
    for i, f in enumerate(result['forms'], 1):
        print(f"Form {i}:")
        print(f"  Page:   {f['url']}")
        print(f"  Action: {f['action']}")
        print(f"  Method: {f['method']}")
        print("  Inputs:")
        for inp in f['inputs']:
            print(f"    - {inp['name']} ({inp['type']})")
        print()

    save_results(result)