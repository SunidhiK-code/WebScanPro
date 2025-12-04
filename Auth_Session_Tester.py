import requests, time, csv, urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WEAK_CREDS = [
    ('admin', 'admin'),
    ('admin', 'password'),
    ('admin', '12345'),
    ('root', 'root'),
    ('user', 'user'),
    ('test', 'test'),
]

class AuthTester:
    def __init__(self, forms):
        self.forms = forms
        self.vulnerabilities = []

    def test_weak_creds(self, form):
        is_login = any('user' in inp['name'].lower() or 'login' in inp['name'].lower() or 'email' in inp['name'].lower()
                       or 'pass' in inp['name'].lower() or 'pwd' in inp['name'].lower()
                       for inp in form['inputs'])
        if not is_login:
            return

        for username, password in WEAK_CREDS:
            test_data = {}
            for inp in form['inputs']:
                name_lower = inp['name'].lower()
                if 'user' in name_lower or 'login' in name_lower or 'email' in name_lower:
                    test_data[inp['name']] = username
                elif 'pass' in name_lower or 'pwd' in name_lower:
                    test_data[inp['name']] = password
                elif inp['type'] not in ['submit','button']:
                    test_data[inp['name']] = ''

            try:
                if form['method'] == 'POST':
                    r = requests.post(form['action'], data=test_data, timeout=5, verify=False, allow_redirects=True)
                else:
                    r = requests.get(form['action'], params=test_data, timeout=5, verify=False, allow_redirects=True)

                indicators = ['welcome','dashboard','logout','profile','success']
                if any(ind in r.text.lower() for ind in indicators):
                    print(f"  Weak creds: {username}/{password} [High]")
                    self.vulnerabilities.append({
                        'type': 'Weak / Default Credentials',
                        'url': form['action'],
                        'parameter': f'{username}/{password}',
                        'severity': 'High'
                    })
                    return
            except:
                pass
            time.sleep(0.3)

    def test_cookies(self, form):
        try:
            session = requests.Session()
            session.get(form['url'], timeout=5, verify=False)
            issues = []
            for cookie in session.cookies:
                if not cookie.secure:
                    issues.append('Missing Secure')
                if not hasattr(cookie, '_rest') or 'httponly' not in str(cookie._rest).lower():
                    issues.append('Missing HttpOnly')
            if issues:
                print(f"  Cookies: {', '.join(issues)} [Medium]")
                self.vulnerabilities.append({
                    'type': 'Insecure Cookies',
                    'url': form['url'],
                    'parameter': ', '.join(issues),
                    'severity': 'Medium'
                })
        except:
            pass

    def test_brute_force(self, form):
        is_login = any('user' in inp['name'].lower() or 'pass' in inp['name'].lower()
                       for inp in form['inputs'])
        if not is_login:
            return
        try:
            for i in range(5):
                test_data = {}
                for inp in form['inputs']:
                    if inp['type'] not in ['submit','button']:
                        test_data[inp['name']] = 'test'
                if form['method'] == 'POST':
                    requests.post(form['action'], data=test_data, timeout=3, verify=False)
                else:
                    requests.get(form['action'], params=test_data, timeout=3, verify=False)
            print("  Brute force: No rate limiting [Medium]")
            self.vulnerabilities.append({
                'type': 'Brute-force Vulnerability',
                'url': form['action'],
                'parameter': 'No rate limiting',
                'severity': 'Medium'
            })
        except:
            pass

    def test_all(self):
        for form in self.forms:
            print(f"\nForm: {form['action']}")
            before = len(self.vulnerabilities)
            self.test_weak_creds(form)
            self.test_brute_force(form)
            self.test_cookies(form)
            if len(self.vulnerabilities) == before:
                print("  No issues found")
        return self.vulnerabilities

    def save_results(self):
        with open("auth_results.csv","w",newline='') as f:
            writer = csv.DictWriter(f, fieldnames=['type','url','parameter','severity'])
            writer.writeheader()
            writer.writerows(self.vulnerabilities)
            writer.writerow({
                'type':'Summary',
                'url':f"{len(self.forms)} forms tested",
                'parameter':f"{len(self.vulnerabilities)} issues found",
                'severity':'-'
            })
        print("Results saved to auth_results.csv")

def load_forms_from_csv(filename="crawler_forms.csv"):
    forms = []
    with open(filename, newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            inputs = []
            for inp in row['Inputs'].split(","):
                name_type = inp.strip()
                if "(" in name_type and ")" in name_type:
                    name, typ = name_type.split("(")
                    typ = typ.replace(")", "")
                    inputs.append({'name': name.strip(), 'type': typ.strip()})
            forms.append({
                'url': row['Page'],
                'action': row['Action'],
                'method': row['Method'],
                'inputs': inputs
            })
    return forms

if __name__ == "__main__":
    print("[*] Authentication and Session testing...")
    forms = load_forms_from_csv("crawler_forms.csv")
    print(f"Forms loaded: {len(forms)}")
    tester = AuthTester(forms)
    vulnerabilities = tester.test_all()
    tester.save_results()
    print(f"Testing completed. Issues found: {len(vulnerabilities)}")