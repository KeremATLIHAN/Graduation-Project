#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mirai_detector.py — Mirai / IoT telnet botnet (2016)
====================================================
SAVUNMA aracı. Mirai, varsayılan parolası değiştirilmemiş IoT cihazlarını
telnet üzerinden brute force ile ele geçirip botnet kurdu. Gerçek Mirai kodu
KULLANILMAZ; yalnızca telnet kimlik doğrulama logundaki izleri tespit ederiz.

Veri kaynağı
------------
--input : telnet auth logu
    <iso_time> <src_ip> LOGIN_FAIL <user> <pass>
    <iso_time> <src_ip> LOGIN_OK   <user> <pass>
    <iso_time> <src_ip> CMD "<cmdline>"

Kurallar (3)
------------
  1) default_creds        -> İMZA     (T1078.001): bilinen varsayılan kullanıcı/parola
  2) telnet_bruteforce    -> EŞİK      (T1110)    : tek IP'den kısa sürede çok başarısız giriş
  3) post_login_download  -> DAVRANIŞ  (T1105)    : başarılı giriş sonrası indirme/çalıştırma

Kullanım
--------
  python mirai_detector.py --input sample_data/mirai_telnet.log --pretty
"""
from __future__ import annotations

import argparse
import re
import sys
from datetime import datetime, timezone
from typing import Optional

import nfcore

EVENT = {
    "key": "mirai",
    "name": "Mirai — IoT telnet botnet",
    "cve": "IoT botnet / telnet",
    "technique": "T1110",
    "primary_label": "Telnet auth logu",
    "secondary_label": "(kullanılmıyor)",
}

# Mirai'nin GERCEK varsayilan kimlik tablosu (kamuya acik kaynak kodundan,
# scanner.c icindeki liste). Botnet bu ciftleri telnet'te deniyordu.
DEFAULT_CREDS = {
    ("root", "xc3511"), ("root", "vizxv"), ("root", "admin"), ("admin", "admin"),
    ("root", "888888"), ("root", "xmhdipc"), ("root", "default"), ("root", "juantech"),
    ("root", "123456"), ("root", "54321"), ("support", "support"), ("root", ""),
    ("admin", "password"), ("root", "root"), ("root", "12345"), ("user", "user"),
    ("admin", ""), ("root", "pass"), ("admin", "admin1234"), ("root", "1111"),
    ("admin", "smcadmin"), ("admin", "1111"), ("root", "666666"), ("root", "password"),
    ("root", "1234"), ("root", "klv123"), ("Administrator", "admin"), ("service", "service"),
    ("supervisor", "supervisor"), ("guest", "guest"), ("guest", "12345"), ("admin1", "password"),
    ("administrator", "1234"), ("666666", "666666"), ("888888", "888888"), ("ubnt", "ubnt"),
    ("root", "klv1234"), ("root", "Zte521"), ("root", "hi3518"), ("root", "jvbzd"),
    ("root", "anko"), ("root", "zlxx."), ("root", "7ujMko0vizxv"), ("root", "7ujMko0admin"),
    ("root", "system"), ("root", "ikwb"), ("root", "dreambox"), ("root", "realtek"),
    ("admin", "1234"), ("admin", "12345"), ("admin", "54321"), ("admin", "123456"),
    ("admin", "pass"), ("admin", "meinsm"), ("tech", "tech"), ("mother", "fucker"),
}

# Basarili giris sonrasi indirme/calistirma belirtecleri
_DOWNLOAD = ("wget", "tftp", "curl", "busybox", "ftpget", "chmod",
             "/bin/busybox", ".sh", "sh ", "dvrhelper", "mirai")

_CMD_RE = re.compile(r'^(?P<ts>\S+)\s+(?P<ip>\S+)\s+CMD\s+"(?P<cmd>.*)"\s*$')
_LOGIN_RE = re.compile(
    r'^(?P<ts>\S+)\s+(?P<ip>\S+)\s+(?P<event>LOGIN_FAIL|LOGIN_OK)\s+'
    r'(?P<user>\S+)(?:\s+(?P<pw>\S*))?\s*$')


def _dt(ts: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def parse_line(line: str) -> Optional[dict]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    m = _CMD_RE.match(line)
    if m:
        d = m.groupdict(); d["kind"] = "cmd"; d["raw"] = line
        return d
    m = _LOGIN_RE.match(line)
    if m:
        d = m.groupdict(); d["kind"] = "login"; d["pw"] = d.get("pw") or ""
        d["raw"] = line
        return d
    return None


# ---- Kurallar --------------------------------------------------------------

def rule_default_creds(recs, source):
    alarms = []
    for r in recs:
        if r["kind"] != "login":
            continue
        if (r["user"], r["pw"]) in DEFAULT_CREDS:
            sev = "critical" if r["event"] == "LOGIN_OK" else "high"
            note = "BASARILI" if r["event"] == "LOGIN_OK" else "deneme"
            alarms.append(nfcore.Alarm(
                timestamp=r["ts"], source=f"{source}:{r['lineno']}",
                rule_name="default_creds", attack_technique="T1078.001",
                severity=sev,
                evidence=f"varsayilan kimlik {r['user']}/{r['pw']} ({note}) src_ip={r['ip']}"))
    return alarms


def rule_telnet_bruteforce(recs, source, threshold=8, window_s=60):
    by_ip = {}
    for r in recs:
        if r["kind"] == "login" and r["event"] == "LOGIN_FAIL":
            by_ip.setdefault(r["ip"], []).append(r)
    alarms = []
    for ip, rs in by_ip.items():
        times = sorted(t for t in (_dt(r["ts"]) for r in rs) if t)
        hit = len(rs) >= threshold and (
            not times or any(
                sum(1 for t in times if 0 <= (t - s).total_seconds() <= window_s) >= threshold
                for s in times))
        if hit:
            alarms.append(nfcore.Alarm(
                timestamp=rs[0]["ts"], source=f"{source} (toplu)",
                rule_name="telnet_bruteforce", attack_technique="T1110",
                severity="high",
                evidence=f"src_ip={ip} {len(rs)} basarisiz telnet giris <= {window_s}s (esik={threshold})"))
    return alarms


def rule_post_login_download(recs, source):
    ok_ips = {r["ip"] for r in recs if r["kind"] == "login" and r["event"] == "LOGIN_OK"}
    alarms = []
    for r in recs:
        if r["kind"] == "cmd" and r["ip"] in ok_ips:
            low = r["cmd"].lower()
            if any(t in low for t in _DOWNLOAD):
                alarms.append(nfcore.Alarm(
                    timestamp=r["ts"], source=f"{source}:{r['lineno']}",
                    rule_name="post_login_download", attack_technique="T1105",
                    severity="critical",
                    evidence=f"basarili giris sonrasi indirme/calistirma: {r['cmd']!r} src_ip={r['ip']}"))
    return alarms


def run_detection(primary: Optional[str] = None,
                  secondary: Optional[str] = None) -> list[dict]:
    alarms = []
    if primary:
        recs = nfcore.load(primary, parse_line)
        alarms += rule_default_creds(recs, primary)
        alarms += rule_telnet_bruteforce(recs, primary)
        alarms += rule_post_login_download(recs, primary)
    return nfcore.to_dicts(alarms)


def main(argv=None):
    p = argparse.ArgumentParser(description="Mirai telnet botnet tespit araci (savunma).")
    p.add_argument("--input", "-i", required=True, help="Telnet auth logu")
    p.add_argument("--out", "-o")
    p.add_argument("--pretty", action="store_true")
    a = p.parse_args(argv)
    alarms = nfcore.run_or_exit(lambda: run_detection(a.input))
    if a.out:
        nfcore.write_json(alarms, a.out)
    nfcore.print_pretty(alarms) if a.pretty else nfcore.jsonl(alarms)
    print(f"\n[ozet] {len(alarms)} alarm.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
