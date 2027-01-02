from pathlib import Path

import pytest
import yaml

from soclab import cli, rules

RULES = Path(__file__).parent.parent / "rules"
DOCUMENTS = [
    (path.name, document)
    for path in sorted(RULES.glob("*.yml"))
    for document in yaml.safe_load_all(path.read_text())
]


def test_rule_ids_are_unique():
    ids = [document["id"] for _, document in DOCUMENTS]
    assert len(ids) == len(set(ids))


def test_every_alert_is_loaded_with_a_technique_and_false_positives():
    alerts = [document for _, document in DOCUMENTS if "correlation" in document]
    detections = rules.load(RULES)
    assert {d.title for d in detections} == {a["title"] for a in alerts}
    assert all(d.techniques for d in detections)
    assert all(a["falsepositives"] for a in alerts)


def test_each_query_reads_only_its_own_stream():
    for detection in rules.load(RULES):
        own, other = ("nginx", "sshd") if detection.title.startswith("Web") else ("sshd", "nginx")
        for query in filter(None, (detection.query, detection.followed_by)):
            assert f'{{job="{own}"}}' in query
            assert f'job="{other}"' not in query


def test_path_scanning_counts_not_found_responses_per_address():
    (detection,) = [d for d in rules.load(RULES) if d.title == "Web Path Scanning"]
    assert detection.level == "medium"
    assert detection.techniques == ("T1595.003",)
    assert "sum by (src_ip)" in detection.query
    assert "status=404" in detection.query
    assert "[5m]" in detection.query
    assert ">= 15" in detection.query


def test_failure_of_the_web_query_is_never_a_pass(monkeypatch, capsys):
    def reject(url, query, at=None):
        if "nginx" in query:
            raise OSError("query failed")
        return []

    monkeypatch.setattr(cli, "query_loki", reject)
    monkeypatch.setattr(cli, "query_events", lambda url, query, seconds: [])
    assert cli.main(["detect", "--rules", str(RULES)]) == 2
    assert "Web Path Scanning" in capsys.readouterr().err


def test_detect_reports_alerts(monkeypatch, capsys):
    hit = {"metric": {"src_ip": "10.0.0.5"}, "value": [0, "12"]}
    monkeypatch.setattr(cli, "query_loki", lambda url, query: [hit] if ">= 10" in query else [])
    monkeypatch.setattr(cli, "query_events", lambda url, query, seconds: [])
    assert cli.main(["detect", "--rules", str(RULES)]) == 1
    expected = "[HIGH] SSH Brute Force (T1110.001) src_ip=10.0.0.5 count=12\n"
    assert capsys.readouterr().out == expected


def test_detect_without_alerts(monkeypatch, capsys):
    monkeypatch.setattr(cli, "query_loki", lambda url, query: [])
    monkeypatch.setattr(cli, "query_events", lambda url, query, seconds: [])
    assert cli.main(["detect", "--rules", str(RULES)]) == 0
    assert capsys.readouterr().out == "no alerts\n"


@pytest.mark.parametrize("command", ["detect", "queries"])
def test_missing_rules_are_an_error(command, tmp_path):
    assert cli.main([command, "--rules", str(tmp_path)]) == 2


def test_unreachable_loki_is_never_a_pass(monkeypatch):
    def refuse(url, query):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(cli, "query_loki", refuse)
    assert cli.main(["detect", "--rules", str(RULES)]) == 2
