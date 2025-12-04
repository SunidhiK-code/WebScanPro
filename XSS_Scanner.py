import requests, time, csv, urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

XSS_PAYLOADS = [
    ("<script>alert('XSS')</script>", "High"),
    ("<svg/onload=alert('XSS')>", "Medium"),
    ("<img src=x onerror=alert('XSS')>", "Medium"),
    ("'><script>alert(1)</script>", "High"),
    ("<iframe src=javascript:alert('XSS')>", "Medium")
]

class XSSScanner:
    def __init__(self, forms):
        self.forms = forms
        self.results = []

    def test_form(self, form):
        print(f"\nChecking form at {form['action']} (method: {form['method']})")
        for input_field in form['inputs']:
            if input_field['type'] in ['hidden','submit','button','file','password']:
                continue
            field_name = input_field['name']

            for payload, severity in XSS_PAYLOADS:
                test_data = {field_name: payload}
                try:
                    if form['method'] == 'POST':
                        r = requests.post(form['action'], data=test_data, timeout=10, verify=False)
                    else:
                        r = requests.get(form['action'], params=test_data, timeout=10, verify=False)

                    evidence = []
                    detected_severity = severity
                    
                    # Raw reflection
                    if payload in r.text:
                        evidence.append("payload_reflected")
                        detected_severity = "High"
                    # Encoded reflection
                    enc = payload.replace("<","&lt;").replace(">","&gt;")
                    if enc in r.text or "&lt;script&gt;" in r.text:
                        evidence.append("encoded_reflection")
                    # JS hint
                    if "alert(" in r.text or "XSS" in r.text:
                        evidence.append("javascript_hint")

                    if evidence:
                        print(f"  payload: {payload} Evidence: {evidence}")
                        self.results.append({
                            'type': 'Cross-Site Scripting (XSS)',
                            'url': form['action'],
                            'parameter': field_name,
                            'severity': detected_severity,
                            'payload': payload,
                            'evidence': ', '.join(evidence)
                        })
                        break

                except Exception as e:
                    pass
                time.sleep(0.2)

    def run(self):
        print("\n[*] Starting XSS Scan...")
        for form in self.forms:
            self.test_form(form)
        print("\nXSS test complete.")
        self.save_results()
        print(f"Total XSS vulnerabilities found: {len(self.results)}")
        return self.results

    def save_results(self):
        with open("xss_results.csv", "w", newline='') as f:
            writer = csv.DictWriter(f, fieldnames=['type','url','parameter','severity','payload','evidence'])
            writer.writeheader()
            writer.writerows(self.results)
        print("Results saved to xss_results.csv")

def run_xss_test(forms):
    if not forms:
        return []
    scanner = XSSScanner(forms)
    return scanner.run()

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
    forms = load_forms_from_csv("crawler_forms.csv")
    print(f"Loaded {len(forms)} forms from crawler output")
    scanner = XSSScanner(forms)
    scanner.run()