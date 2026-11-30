"""Tests for the BENSAM Framework prototype."""

import json

import pytest

from audit import SmartContract
from core import BENSAMFramework


@pytest.mark.parametrize(
    "device, expected",
    [
        ({"name": "HP_Elitebook", "type": "Laptop", "ip": "192.168.0.10", "os": "Windows 11"}, "Compliant"),
        ({"name": "Old_Laptop", "type": "Laptop", "ip": "192.168.0.11", "os": "Windows 7"}, "Outdated or unverified OS version"),
        ({"name": "Office_Printer", "type": "Printer", "ip": "192.168.0.15", "os": "Embedded OS"}, "Unauthorized external communication"),
        ({"name": "Main_Router", "type": "Router", "ip": "192.168.0.1", "os": "RouterOS"}, "Compliant"),
        ({"name": "Edge_Router", "type": "Router", "ip": "10.0.0.1", "os": "RouterOS"}, "Router outside internal network range"),
        ({"name": "Smart_Camera", "type": "IoT", "ip": "192.168.0.25", "os": "TinyLinux"}, "Open port detected on IoT device"),
        ({"name": "Unknown", "type": "Switch", "ip": "192.168.0.2", "os": "?"}, "Unknown device type or policy not defined"),
    ],
)
def test_policy_rules(device, expected):
    assert SmartContract().check_policy(device) == expected


def test_full_run_writes_report(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    BENSAMFramework().run()

    reports = list(tmp_path.glob("bensam_report_*.json"))
    assert len(reports) == 1

    report = json.loads(reports[0].read_text())
    assert report["metadata"]["total_devices"] == 4
    assert report["metadata"]["total_violations"] == 2
    flagged = {v["device"]["name"] for v in report["violations"]}
    assert flagged == {"Office_Printer", "Smart_Camera"}
