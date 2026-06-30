from pcap_threat.cli import parse_args
from pcap_threat.output_writer import write_output
from pcap_threat.pipeline import run_pipeline


def main() -> None:
    """CLI entry point for parsing, detection, and report output."""

    args = parse_args()
    report = run_pipeline(args)
    write_output(report, args)
