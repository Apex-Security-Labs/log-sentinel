from datetime import datetime, timedelta

from engine.parser import parse_line
from engine.risk_score import calculate_risk, classify_risk
from engine.detection import detect_threats


def make_event(seconds, status="FAILED",
               ip="192.168.1.50"):
    return {
        "timestamp": datetime(2026, 7, 1, 9, 0, 0)
        + timedelta(seconds=seconds),
        "event_type": "authentication",
        "status": status,
        "ip_address": ip
    }


def test_valid_log():
    event = parse_line(
        "2026-07-01 09:00:01 LOGIN FAILED 192.168.1.50"
    )
    assert event is not None
    assert event["status"] == "FAILED"
    assert event["ip_address"] == "192.168.1.50"


def test_invalid_log():
    assert parse_line("invalid log entry") is None


def test_invalid_ip():
    assert parse_line(
        "2026-07-01 09:00:01 LOGIN FAILED 999.999.999.999"
    ) is None


def test_risk_score():
    assert calculate_risk(3, True) == 95


def test_risk_limit():
    assert calculate_risk(20) == 100


def test_severity():
    assert classify_risk(95) == "Critical"
    assert classify_risk(60) == "High"
    assert classify_risk(30) == "Medium"
    assert classify_risk(15) == "Low"


def test_brute_force():
    events = [
        make_event(0),
        make_event(5),
        make_event(10),
        make_event(15)
    ]
    alerts = detect_threats(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "Possible Brute Force"
    assert alerts[0]["risk_score"] == 60


def test_account_compromise():
    events = [
        make_event(0),
        make_event(5),
        make_event(10),
        make_event(15, "SUCCESS")
    ]
    alerts = detect_threats(events)
    assert len(alerts) == 1
    assert alerts[0]["risk_score"] == 95
    assert alerts[0]["severity"] == "Critical"


def test_below_threshold():
    events = [
        make_event(0),
        make_event(5)
    ]
    assert detect_threats(events) == []


def test_expired_window():
    events = [
        make_event(0),
        make_event(70),
        make_event(140),
        make_event(210)
    ]
    assert detect_threats(events) == []


def test_separate_ip_addresses():
    events = [
        make_event(0, ip="192.168.1.10"),
        make_event(5, ip="192.168.1.20"),
        make_event(10, ip="192.168.1.30"),
        make_event(15, ip="192.168.1.40")
    ]
    assert detect_threats(events) == []


def test_normal_login():
    events = [
        make_event(0, "SUCCESS")
    ]
    assert detect_threats(events) == []
