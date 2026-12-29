import json
from rich.table import Table
from rich.console import Console

class ReportGenerator:
    def __init__(self, findings):
        self.findings = findings
        self.console = Console()

    def save(self, filename):
        with open(filename, 'w') as f:
            json.dump(self.findings, f, indent=4)
        self._print_summary()

    def _print_summary(self):
        table = Table(title="Vanguard Threat Detection Summary")
        table.add_column("Type", style="cyan")
        table.add_column("Severity", style="magenta")
        table.add_column("Source", style="green")

        for f in self.findings:
            table.add_row(f['type'], f['severity'], f['source'])
        
        self.console.print(table)