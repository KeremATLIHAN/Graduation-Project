# -*- coding: utf-8 -*-
"""
test_events.py — Equifax / Mirai / Colonial detektorleri icin otomatik testler
==============================================================================
Her olay icin: saldirili veri alarm uretir, temiz veri 0 alarm, kurallar dogru.

    python -m pytest tests/test_events.py -v
    python tests/test_events.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
SD = os.path.join(ROOT, "sample_data")

import equifax_detector
import mirai_detector
import colonial_detector
import heartbleed_detector

sys.path.insert(0, os.path.join(ROOT, "lab"))
import make_heartbleed_pcap

REQUIRED = {"timestamp", "source", "rule_name", "attack_technique", "severity", "evidence"}


def _rules(alarms):
    return {a["rule_name"] for a in alarms}


def _check_fields(alarms):
    for a in alarms:
        assert REQUIRED.issubset(a.keys()), f"eksik alan: {a}"


# --- Equifax ----------------------------------------------------------------

def test_equifax_attack():
    a = equifax_detector.run_detection(
        os.path.join(SD, "equifax_requests.log"), os.path.join(SD, "equifax_proc.log"))
    r = _rules(a)
    assert {"ognl_signature", "ognl_scan", "web_process_exec"} <= r
    _check_fields(a)


def test_equifax_clean():
    a = equifax_detector.run_detection(
        os.path.join(SD, "equifax_clean_requests.log"),
        os.path.join(SD, "equifax_clean_proc.log"))
    assert a == [], f"temiz veride alarm: {a}"


# --- Mirai ------------------------------------------------------------------

def test_mirai_attack():
    a = mirai_detector.run_detection(os.path.join(SD, "mirai_telnet.log"))
    r = _rules(a)
    assert {"default_creds", "telnet_bruteforce", "post_login_download"} <= r
    _check_fields(a)


def test_mirai_clean():
    a = mirai_detector.run_detection(os.path.join(SD, "mirai_clean.log"))
    assert a == [], f"temiz veride alarm: {a}"


# --- Colonial ---------------------------------------------------------------

def test_colonial_attack():
    a = colonial_detector.run_detection(os.path.join(SD, "colonial_auth.log"))
    r = _rules(a)
    assert {"failed_then_success", "offhours_or_foreign", "dormant_account_active"} <= r
    _check_fields(a)


def test_colonial_clean():
    a = colonial_detector.run_detection(os.path.join(SD, "colonial_clean.log"))
    assert a == [], f"temiz veride alarm: {a}"


# --- Heartbleed (pcap) ------------------------------------------------------

def test_heartbleed_attack(tmp_path):
    pcap = str(tmp_path / "atk.pcap")
    make_heartbleed_pcap.build_attack(pcap)
    a = heartbleed_detector.run_detection(pcap)
    r = _rules(a)
    assert {"oversized_heartbeat", "heartbeat_flood", "pre_handshake_heartbeat"} <= r
    _check_fields(a)


def test_heartbleed_clean(tmp_path):
    pcap = str(tmp_path / "clean.pcap")
    make_heartbleed_pcap.build_clean(pcap)
    a = heartbleed_detector.run_detection(pcap)
    assert a == [], f"temiz pcap'te alarm: {a}"


def test_all_techniques_present():
    """Her olay en az bir ATT&CK teknigi uretmeli."""
    for mod, args in [
        (equifax_detector, (os.path.join(SD, "equifax_requests.log"), os.path.join(SD, "equifax_proc.log"))),
        (mirai_detector, (os.path.join(SD, "mirai_telnet.log"), None)),
        (colonial_detector, (os.path.join(SD, "colonial_auth.log"), None)),
    ]:
        alarms = mod.run_detection(*args)
        assert alarms, f"{mod.__name__} alarm uretmeliydi"
        assert all(a["attack_technique"].startswith("T") for a in alarms)


if __name__ == "__main__":
    import inspect
    import tempfile
    from pathlib import Path
    funcs = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    with tempfile.TemporaryDirectory() as td:
        for fn in funcs:
            try:
                if "tmp_path" in inspect.signature(fn).parameters:
                    fn(Path(td))          # pytest tmp_path yerine gecici klasor
                else:
                    fn()
                print(f"  PASS  {fn.__name__}")
            except AssertionError as e:
                failed += 1; print(f"  FAIL  {fn.__name__}: {e}")
    print(f"\n{len(funcs) - failed}/{len(funcs)} test gecti.")
    sys.exit(1 if failed else 0)
