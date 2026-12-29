import os
import re
from datetime import datetime

class ThreatEngine:
    def __init__(self, config):
        self.config = config
        self.findings = []

    def analyze_path(self, path):
        if os.path.isfile(path):
            self._process_file(path)
        elif os.path.isdir(path):
            for root, _, files in os.walk(path):
                for file in files:
                    self._process_file(os.path.join(root, file))
        return self.findings

    def _process_file(self, file_path):
        rules = self.config.get('detection_rules', {})
        
        with open(file_path, 'r', errors='ignore') as f:
            for line_no, line in enumerate(f, 1):
                # Check Zyxel CVE-2020-29583
                if rules['zyxel_hardcoded_creds']['enabled']:
                    for ident in rules['zyxel_hardcoded_creds']['identifiers']:
                        if ident in line:
                            self.findings.append({
                                "timestamp": datetime.utcnow().isoformat(),
                                "type": "HARDCODED_CREDENTIAL_USE",
                                "severity": "CRITICAL",
                                "source": file_path,
                                "line": line_no,
                                "detail": f"Found Zyxel backdoor account: {ident}"
                            })

                # Check Zoho CVE-2020-10189 / CVE-2019-8394
                if rules['zoho_file_upload']['enabled']:
                    for pattern in rules['zoho_file_upload']['patterns']:
                        if pattern in line:
                            self.findings.append({
                                "timestamp": datetime.utcnow().isoformat(),
                                "type": "UNAUTHORIZED_FILE_UPLOAD",
                                "severity": "HIGH",
                                "source": file_path,
                                "line": line_no,
                                "detail": f"Found Zoho upload pattern: {pattern}"
                            })
