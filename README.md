# PCAP Threat Analyzer

A Python-based PCAP threat analyzer.
*Built for learning purposes.*

## Description

Its main goal is to read PCAP files, extract network/packet information, and later expand into traffic analysis and simple threat detection.
*Current focus is foundation first, not yet focused on full detection.*

## Current Features (v1.0)
- PCAP parsing: normalizes IPv4 and IPv6 endpoints, TCP/UDP ports, and DNS request fields.
- Traffic statistics: protocol counts, top source IPs, top destination ports.
- Threat detection: port scan, high connection volume, DNS query volume patterns.
- Output modes: readable text report and file export via -f/--output-file (json or text).
- DNS-aware analysis: counts requests, not replies, and groups query names case-insensitively.
- Runtime metrics for both parsing and pipeline workflows.
- Improved input and error handling for invalid thresholds, file usage, and cleaner parser errors.
- PoC validation: includes controlled port-scan and DNS-query scenarios with Wireshark evidence and analyzer outputs.

## Project Structure
- `main.py`: compatibility entry point for running the project as a script.
- `pcap_threat/app.py`: application entry point.
  - `main()`: connects argument parsing, pipeline execution, and final output writing.
- `pcap_threat/__main__.py`: allows running the package with `python -m pcap_threat`.
- `pcap_threat/cli.py`: handles command-line arguments and input validation.
  - `parse_args()`: defines supported CLI options and validates threshold values.
- `pcap_threat/config.py`: stores CLI defaults and supported option values.
- `pcap_threat/pipeline.py`: coordinates the analyzer workflow.
  - `run_pipeline()`: runs parsing, statistics, detections, runtime metrics, and report assembly.
- `pcap_threat/pcap_parser.py`: handles PCAP parsing and packet normalization.
  - `parse_pcap()`: reads a PCAP file and converts its packets into a simpler internal structure.
- `pcap_threat/traffic_stats.py`: handles baseline traffic aggregation.
  - `compute_basic_stats()`: computes protocol, IP, port, and DNS statistics.
- `pcap_threat/detection_rules.py`: contains threat-detection patterns.
  - `detect_threats()`: returns structured findings by detection type.
- `pcap_threat/reporting.py`: handles output formatting.
  - `build_report()`: assembles parsed packets, stats, and detections into one report object.
  - `render_text_report()`: prints the report in terminal format with sections.
  - `render_json()`: serializes the report object to JSON output.
  - `print_section()`: formats section output and detection findings for readability.
  - `build_detection_summary()`: summary for report findings.
  - `render_text_report_impl()`: internal renderer used by text output paths.
- `pcap_threat/output_writer.py`: handles terminal output and file export behavior.
  - `write_output()`: writes clean report output to files or prints it to the terminal.
  - `normalize_output_path()`: adds `.txt` or `.json` extensions when needed.
- `tests/`: unit tests for CLI parsing, PCAP parsing, pipeline flow, traffic statistics, detection rules, reporting, and output writing.
- `pyproject.toml`: project metadata, runtime dependencies, and the development dependency group.
- `uv.lock`: resolved dependency versions for reproducible environments.

## Documentation
- `docs/examples.md`: common CLI commands for text output, JSON output, exports, and threshold tuning.
- `docs/validation.md`: validation checklist, PoC notes, and future VM lab direction.
- `writeup/write-up.md`: PoC write-up with Wireshark screenshots and analyzer observations.

## Setup
Prerequisites: uv and Python 3.10 or newer. Run commands from the repository root.
Create the project-local `.venv` and install the locked runtime and development dependencies:

```bash
uv sync --locked
```

No manual environment activation is needed. Run the analyzer and tests through uv:

```bash
uv run --locked python -m pcap_threat --help
uv run --locked pytest
```

For a runtime-only environment, use `uv sync --locked --no-dev` and run the analyzer
with `uv run --locked --no-dev python -m pcap_threat <capture.pcap>`.

Dependencies are declared in `pyproject.toml`; commit it together with `uv.lock`
when intentionally changing dependencies. The previous requirements files are no longer used.
