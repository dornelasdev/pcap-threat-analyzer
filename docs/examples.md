# Usage Examples

This file collects common commands for running the PCAP Threat Analyzer during development, validation, and demos.

Run `uv sync --locked` from the repository root first. No manual `.venv` activation is needed.

## Basic Text Report

```bash
uv run --locked python -m pcap_threat samples/sample.pcap
```

Compatibility script execution is also supported:

```bash
uv run --locked python main.py samples/sample.pcap
```

## Compact Text Report

```bash
uv run --locked python -m pcap_threat samples/sample.pcap --detail compact
```

## JSON Report To Terminal

```bash
uv run --locked python -m pcap_threat samples/sample.pcap -o json
```

## Export Report To File

Text output:

```bash
uv run --locked python -m pcap_threat samples/sample.pcap -f outputs/report.txt
```

JSON output:

```bash
uv run --locked python -m pcap_threat samples/sample.pcap -o json -f outputs/report.json
```

## Override Detection Thresholds

These values are useful for PoC/demo captures where the default thresholds may be too strict.

```bash
uv run --locked python -m pcap_threat samples/sample.pcap \
  --port-scan-threshold 10 \
  --hcv-threshold 30 \
  --dns-unique-threshold 3
```

## Notes

- Default thresholds are intended to be less noisy than demo thresholds.
- The port-scan threshold counts distinct ports for each source/destination IP pair across the capture. Ports spread across different hosts do not combine into one finding.
- Full text and JSON list up to five `sample_packet_numbers` per possible port-scan finding, one for each of the first distinct ports observed. These numbers refer to the original capture: use the same file in Wireshark and look for the matching frame numbers. The sample does not limit the port count.
- Raw PCAP samples should stay local unless they are sanitized and safe to publish.
- Use `--detail compact` when you only need a quick summary of findings.
