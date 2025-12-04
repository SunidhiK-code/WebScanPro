from datetime import datetime

class ReportGenerator:
    def __init__(self, target, vulnerabilities):
        self.target = target
        self.date = datetime.now().strftime("%d-%m-%Y")
        self.vulns = vulnerabilities

    def generate(self):
        # Start HTML
        html = f"""
        <html>
        <head>
            <meta charset="UTF-8">
            <title>Security Report</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                h1 {{ color: #333; }}
                table {{ border-collapse: collapse; width: 100%; margin-top: 20px; }}
                th, td {{ border: 1px solid #ccc; padding: 8px; text-align: left; }}
                th {{ background: #f2f2f2; }}
                .high {{ color: red; font-weight: bold; }}
                .medium {{ color: orange; }}
                .low {{ color: green; }}
            </style>
        </head>
        <body>
            <h1>Security Report</h1>
            <p><b>Target:</b> {self.target} | <b>Date:</b> {self.date}</p>
            <table>
                <tr>
                    <th>#</th>
                    <th>Type</th>
                    <th>URL</th>
                    <th>Severity</th>
                    <th>Notes</th>
                </tr>
        """

        # Add vulnerabilities
        if not self.vulns:
            html += """<tr><td colspan="5" style="text-align:center; color:green;">No vulnerabilities detected</td></tr>"""
        else:
            for i, v in enumerate(self.vulns, 1):
                sev = v.get('severity', 'Low').lower()
                html += f"""
                <tr>
                    <td>{i}</td>
                    <td>{v.get('type','')}</td>
                    <td>{v.get('url','')}</td>
                    <td class="{sev}">{v.get('severity','')}</td>
                    <td>{v.get('parameter','')}</td>
                </tr>
                """

        # Close HTML
        html += """
            </table>
        </body>
        </html>
        """

        # Save file
        with open("security_report.html", "w", encoding="utf-8") as f:
            f.write(html)
        print("Security report saved: security_report.html")

# Helper function
def generate_report(target, vulnerabilities):
    ReportGenerator(target, vulnerabilities).generate()

if __name__ == "__main__":
    print("Generating Security Report...")
    # Example run with empty list
    generate_report("http://localhost", [])