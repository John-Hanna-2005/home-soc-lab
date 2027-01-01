"""The ordered rule: a brute force and then a successful login."""

import shutil
from pathlib import Path

import pytest

from soclab import cli, rules

RULES = Path(__file__).parent.parent / "rules"
TITLE = "SSH Login After Brute Force"


def fake_loki(monkeypatch, failures, logins, source="10.0.0.5"):
    """Stand in for Loki: failures and logins are times in seconds from one address."""

    def query_loki(url, query, at=None):
        if ">= 10" not in query:
            return []
        now = 1000 if at is None else at / 1e9
        count = sum(now - 300 < failure <= now for failure in failures)
        return [{"metric": {"src_ip": source}, "value": [now, str(count)]}] if count >= 10 else []

    def get(url, endpoint, **params):
        values = [[str(int(at * 1e9)), "line"] for at in logins]
        return [{"stream": {"src_ip": "10.0.0.5", "user": "analyst"}, "values": values}]

    monkeypatch.setattr(cli, "query_loki", query_loki)
    monkeypatch.setattr(cli, "get", get)


def detect(capsys):
    code = cli.main(["detect", "--rules", str(RULES)])
    return code, [line for line in capsys.readouterr().out.splitlines() if TITLE in line]


def test_rule_is_critical_and_tagged():
    (detection,) = [d for d in rules.load(RULES) if d.title == TITLE]
    assert detection.level == "critical"
    assert detection.techniques == ("T1110.001", "T1078")
    assert detection.window_seconds == 300


def test_login_after_failures_alerts_once_per_account(monkeypatch, capsys):
    fake_loki(monkeypatch, failures=range(900, 911), logins=[920, 930])
    assert detect(capsys) == (
        1,
        [f"[CRITICAL] {TITLE} (T1110.001, T1078) src_ip=10.0.0.5 user=analyst count=11"],
    )


@pytest.mark.parametrize(
    "failures, logins, source",
    [
        (range(900, 912), [890], "10.0.0.5"),  # logged in before the failures
        (range(900, 909), [920], "10.0.0.5"),  # too few failures
        (range(600, 612), [950], "10.0.0.5"),  # failures too long before the login
        (range(900, 912), [], "10.0.0.5"),  # never logged in
        (range(900, 912), [920], "10.0.0.9"),  # failures came from another address
    ],
)
def test_other_sequences_stay_quiet(monkeypatch, capsys, failures, logins, source):
    fake_loki(monkeypatch, failures, logins, source)
    assert detect(capsys)[1] == []


def test_the_login_window_uses_lokis_clock(monkeypatch):
    asked = {}
    monkeypatch.setattr(cli, "get", lambda url, endpoint, **params: asked.update(params) or [])
    cli.query_events("http://loki", "{}", 300)
    assert asked["since"] == "300s"
    assert "start" not in asked and "end" not in asked


def test_too_many_logins_to_check_is_never_a_pass(monkeypatch, capsys):
    fake_loki(monkeypatch, failures=[], logins=[900] * cli.EVENT_LIMIT)
    assert cli.main(["detect", "--rules", str(RULES)]) == 2
    assert TITLE in capsys.readouterr().err


def test_failure_while_checking_the_order_is_never_a_pass(monkeypatch):
    def refuse(url, endpoint, **params):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(cli, "query_loki", lambda url, query, at=None: [])
    monkeypatch.setattr(cli, "get", refuse)
    assert cli.main(["detect", "--rules", str(RULES)]) == 2


@pytest.mark.parametrize(
    "old, new",
    [
        ("[ssh_brute_force, ssh_successful_login]", "[ssh_successful_login, ssh_brute_force]"),
        ("timespan: 5m", "timespan: 10m"),
        ("group-by: [src_ip]", "group-by: [user]"),
    ],
)
def test_ordered_rules_that_cannot_be_checked_are_rejected(tmp_path, old, new):
    shutil.copytree(RULES, tmp_path, dirs_exist_ok=True)
    path = tmp_path / "ssh_login_after_brute_force.yml"
    path.write_text(path.read_text().replace(old, new))
    with pytest.raises(ValueError, match="unsupported ordered rule"):
        rules.load(tmp_path)
