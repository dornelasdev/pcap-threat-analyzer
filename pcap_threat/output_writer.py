import os
from argparse import Namespace
from typing import Any, Dict

from pcap_threat.reporting import render_json, render_text_report


def write_output(report: Dict[str, Any], args: Namespace) -> None:
    """Render the report and either print it or write it to a file."""

    output_content = build_output_content(report, args)

    if args.output_file:
        output_path = normalize_output_path(args.output_file, args.output)
        parent_dir = os.path.dirname(output_path)

        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(output_content)

        print(f"Report saved to: {output_path}")
        return

    if args.output == "text":
        render_text_report(report, detail=args.detail, to_string=False)
    else:
        print(output_content)


def build_output_content(report: Dict[str, Any], args: Namespace) -> str:
    """Build clean, non-colored output content for exported reports."""

    if args.output == "json":
        return render_json(report)

    text_output = render_text_report(report, detail=args.detail, to_string=True)
    return text_output or ""


def normalize_output_path(output_path: str, output_format: str) -> str:
    """Add the expected extension when the user omits it."""

    if output_format == "json" and not output_path.lower().endswith(".json"):
        return f"{output_path}.json"

    if output_format == "text" and not output_path.lower().endswith(".txt"):
        return f"{output_path}.txt"

    return output_path
