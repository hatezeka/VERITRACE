import json
import socket
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
GAZ = DATA / "derived" / "attack_gazetteer.json"

# Tiny synthetic gazetteer (not ATT&CK data) used by unit tests so they run without downloaded data.
SYNTH_ENTRIES = [
    {"id": "G9001", "stixId": "intrusion-set--1", "type": "THREAT_ACTOR", "name": "Paper Heron",
     "names": ["Paper Heron", "HERON-9"], "status": "ACTIVE"},
    {"id": "S9001", "stixId": "malware--1", "type": "MALWARE", "name": "Quillbot",
     "names": ["Quillbot", "QuillLoader"], "status": "ACTIVE"},
    {"id": "S9002", "stixId": "tool--1", "type": "TOOL", "name": "netscan9", "names": ["netscan9"], "status": "ACTIVE"},
    {"id": "S9003", "stixId": "tool--2", "type": "TOOL", "name": "at", "names": ["at"], "status": "ACTIVE"},
    {"id": "S9004", "stixId": "malware--2", "type": "MALWARE", "name": "Twin", "names": ["Twinpeak"], "status": "ACTIVE"},
    {"id": "S9005", "stixId": "tool--3", "type": "TOOL", "name": "Twin2", "names": ["Twinpeak"], "status": "ACTIVE"},
    {"id": "S9006", "stixId": "malware--3", "type": "MALWARE", "name": "Oldbug", "names": ["Oldbug"], "status": "REVOKED"},
    {"id": "C9001", "stixId": "campaign--1", "type": "CAMPAIGN", "name": "Operation Sandglass",
     "names": ["Operation Sandglass"], "status": "ACTIVE"},
    {"id": "T1059", "stixId": "attack-pattern--1", "type": "ATTACK_TECHNIQUE", "name": "Command and Scripting Interpreter",
     "names": ["Command and Scripting Interpreter"], "status": "ACTIVE"},
    {"id": "T1059.001", "stixId": "attack-pattern--2", "type": "ATTACK_TECHNIQUE", "name": "PowerShell",
     "names": ["PowerShell"], "status": "ACTIVE"},
    {"id": "T1193", "stixId": "attack-pattern--3", "type": "ATTACK_TECHNIQUE", "name": "Spearphishing Attachment",
     "names": ["Spearphishing Attachment"], "status": "REVOKED"},
    {"id": "TA0002", "stixId": "x-mitre-tactic--1", "type": "ATTACK_TACTIC", "name": "Execution",
     "names": ["Execution"], "status": "ACTIVE"},
]


@pytest.fixture
def synth_gazetteer():
    from veritrace_b02.entities import GazetteerNER
    return GazetteerNER(SYNTH_ENTRIES, release="SYNTHETIC-TEST")


@pytest.fixture
def no_network(monkeypatch):
    """Any attempt to open a network connection fails the test."""
    def deny(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket, "create_connection", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    yield


def needs_data(*names):
    missing = [n for n in names if not (DATA / n).exists()]
    return pytest.mark.skipif(bool(missing), reason=f"qualified data not acquired: {missing}")
