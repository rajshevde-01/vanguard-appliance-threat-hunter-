#!/usr/bin/env python3
import argparse
import sys
import yaml
from rich.console import Console
from src.core import ThreatEngine
from src.reporter import ReportGenerator

console = Console()

def main():
    parser = argparse.ArgumentParser(description="Vanguard Appliance Threat Hunter")
    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser("scan", help="Scan log files for IOCs")
    scan_parser.add_argument("--path", required=True, help="Path to logs or directory")
    scan_parser.add_argument("--config", default="config.example.yaml", help="Path to config")
    scan_parser.add_argument("--output", default="vanguard_report.json", help="Output filename")

    args = parser.parse_args()

    if args.command == "scan":
        with open(args.config, 'r') as f:
            config = yaml.safe_load(f)
        
        console.print("[bold blue]Vanguard Engine Initializing...[/bold blue]")
        engine = ThreatEngine(config)
        results = engine.analyze_path(args.path)
        
        reporter = ReportGenerator(results)
        reporter.save(args.output)
        console.print(f"[bold green]Scan complete. Report saved to {args.output}[/bold green]")
    else:
        parser.print_help()

if __name__ == "__main__":
    main()