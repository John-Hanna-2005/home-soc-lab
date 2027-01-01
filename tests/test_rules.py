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


def test_queries_read_only_the_sshd_stream():
    detections = rules.load(RULES)
    queries = [q for d in detections for q in (d.query, d.followed_by) if q]
    assert all('{job="sshd"}' in q for q in queries)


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
