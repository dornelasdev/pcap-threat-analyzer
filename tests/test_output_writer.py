from argparse import Namespace
import json

from pcap_threat.output_writer import build_output_content, normalize_output_path, write_output


def make_args(output="text", output_file=None, detail="full"):
    return Namespace(output=output, output_file=output_file, detail=detail)


def test_normalize_output_path_adds_expected_extension():
    assert normalize_output_path("outputs/report", "json") == "outputs/report.json"
    assert normalize_output_path("outputs/report", "text") == "outputs/report.txt"


def test_normalize_output_path_keeps_existing_extension():
    assert normalize_output_path("outputs/report.json", "json") == "outputs/report.json"
    assert normalize_output_path("outputs/report.txt", "text") == "outputs/report.txt"


def test_build_output_content_returns_json_string(sample_report):
    output = build_output_content(sample_report, make_args(output="json"))

    assert json.loads(output)["summary"]["total_packets"] == 2


def test_write_output_creates_text_file_with_clean_content(tmp_path, sample_report):
    output_path = tmp_path / "report"
    args = make_args(output="text", output_file=str(output_path))

    write_output(sample_report, args)

    written_file = tmp_path / "report.txt"
    content = written_file.read_text(encoding="utf-8")

    assert written_file.exists()
    assert "No. of parsed packets: 2" in content
    assert "\033" not in content


def test_write_output_creates_json_file(tmp_path, sample_report):
    output_path = tmp_path / "report"
    args = make_args(output="json", output_file=str(output_path))

    write_output(sample_report, args)

    written_file = tmp_path / "report.json"
    content = json.loads(written_file.read_text(encoding="utf-8"))

    assert written_file.exists()
    assert content["summary"]["total_packets"] == 2
