# Usage Examples

This file collects common commands for running the PCAP Threat Analyzer during development, validation, and demos.

## Basic Text Report

```bash
python3 -m pcap_threat samples/sample.pcap
```

Compatibility script execution is also supported:

```bash
python3 main.py samples/sample.pcap
```

## Compact Text Report

```bash
python3 -m pcap_threat samples/sample.pcap --detail compact
```

## JSON Report To Terminal

```bash
python3 -m pcap_threat samples/sample.pcap -o json
```

## Export Report To File

Text output:

```bash
python3 -m pcap_threat samples/sample.pcap -f outputs/report.txt
```

JSON output:

```bash
python3 -m pcap_threat samples/sample.pcap -o json -f outputs/report.json
```

## Override Detection Thresholds

These values are useful for PoC/demo captures where the default thresholds may be too strict.

```bash
python3 -m pcap_threat samples/sample.pcap \
  --port-scan-threshold 10 \
  --hcv-threshold 30 \
  --dns-unique-threshold 3
```

## Notes

- Default thresholds are intended to be less noisy than demo thresholds.
- Raw PCAP samples should stay local unless they are sanitized and safe to publish.
- Use `--detail compact` when you only need a quick summary of findings.
