# Validation Notes

This document describes the current validation workflow for the analyzer.

## Validation Goals

- Confirm that PCAP parsing works across normal and suspicious captures.
- Confirm that text and JSON report output remain consistent.
- Confirm that detection thresholds can be tuned without code changes.
- Compare analyzer output with manual Wireshark inspection.

## Recommended Checks

Install development dependencies:

```bash
python3 -m pip install -r requirements-dev.txt
```

Compile Python files:

```bash
python3 -m py_compile main.py pcap_threat/*.py tests/*.py
```

Run default text output:

```bash
python3 -m pcap_threat samples/sample.pcap
```

Run compact output:

```bash
python3 -m pcap_threat samples/sample.pcap --detail compact
```

Run JSON export:

```bash
python3 -m pcap_threat samples/sample.pcap -o json -f outputs/report.json
```

Run threshold validation:

```bash
python3 -m pcap_threat samples/sample.pcap --hcv-threshold 0
```

Expected behavior: the CLI should return a clear validation error.

## PoC Validation

The current write-up includes two controlled validation scenarios:

- DNS query capture with Wireshark evidence.
- Local SYN scan capture generated with `nmap` and captured with `tcpdump`.

See `writeup/write-up.md` for screenshots, commands, and observations.

## Future VM Lab Direction

For stronger validation, use a small VM lab:

- attacker VM: runs `nmap` and other traffic generators
- target VM: exposes controlled services
- capture point: target VM, attacker VM, or host bridge interface

This should provide more realistic packet flows than localhost-only PoCs.
