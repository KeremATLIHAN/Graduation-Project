#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
colonial_detector.py — Colonial Pipeline / VPN valid accounts (Mayıs 2021)
=========================================================================
SAVUNMA aracı. Kamuya yansıyan bilgilere göre saldırganlar, MFA'sı olmayan
eski/atıl bir VPN hesabının parolasıyla içeri girdi. Fidye yazılımı aşaması
yalnızca senaryodur; biz kimlik doğrulama logundaki izleri tespit ederiz.

Veri kaynağı
------------
--input : VPN/SSH kimlik doğrulama logu
    <iso_time> <src_ip> AUTH_FAIL <user>
    <iso_time> <src_ip> AUTH_OK   <user>

Kurallar (3) — hepsi DAVRANIŞ/EŞİK (bu olayın doğası gereği)
-----------------------------------------------------------
  1) failed_then_success     (T1110/T1078): ardışık başarısızlık sonrası başarılı giriş
  2) offhours_or_foreign     (T1078)      : gece saati veya ofis dışı IP'den başarılı giriş
  3) dormant_account_active  (T1078)      : uzun süredir atıl hesabın aniden aktifleşmesi

Kullanım
--------
  python colonial_detector.py --input sample_data/colonial_auth.log --pretty
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from typing import Optional

import nfcore

EVENT = {
    "key": "colonial",
    "name": "Colonial Pipeline — VPN",
    "cve": "Fidye / Valid Accounts",
    "technique": "T1078",
    "primary_label": "VPN/SSH auth logu",
    "secondary_label": "(kullanılmıyor)",
}

# Ofis / kurumsal kaynaklar (allow-list). Bunun disi "yabanci" sayilir.
OFFICE_PREFIXES = ("198.51.100.", "10.", "192.168.", "172.16.")
# Uzun suredir kullanilmayan / emekli hesaplar (envanterden gelir).
DORMANT_ACCOUNTS = {"vpn_legacy", "contractor2019", "jsmith_old", "backup_svc"}
# Gece araligi (UTC saat) — alisilmadik giris saati.
NIGHT_HOURS = set(range(0, 6))   # 00:00–05:59
FAIL_THRESHOLD = 3               # basarili giristen once kac basarisiz


def _dt(ts: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def parse_line(line: str) -> Optional[dict]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    parts = line.split()
    if len(parts) < 4 or parts[2] not in ("AUTH_FAIL", "AUTH_OK"):
        return None
    return {"ts": parts[0], "ip": parts[1], "event": parts[2],
            "user": parts[3], "raw": line}


def _is_foreign(ip: str) -> bool:
    return not any(ip.startswith(p) for p in OFFICE_PREFIXES)


# ---- Kurallar --------------------------------------------------------------

def rule_failed_then_success(recs, source):
    """Kullanici bazinda zaman sirasinda: >=N basarisiz hemen ardindan basarili."""
    by_user = {}
    for r in recs:
        by_user.setdefault(r["user"], []).append(r)
    alarms = []
    for user, rs in by_user.items():
        rs = sorted(rs, key=lambda r: _dt(r["ts"]) or datetime.min.replace(tzinfo=timezone.utc))
        fails = 0
        for r in rs:
            if r["event"] == "AUTH_FAIL":
                fails += 1
            elif r["event"] == "AUTH_OK":
                if fails >= FAIL_THRESHOLD:
                    alarms.append(nfcore.Alarm(
                        timestamp=r["ts"], source=f"{source}:{r['lineno']}",
                        rule_name="failed_then_success", attack_technique="T1110",
                        severity="high",
                        evidence=f"{fails} basarisiz sonra BASARILI giris user={user} src_ip={r['ip']}"))
                fails = 0
    return alarms


def rule_offhours_or_foreign(recs, source):
    alarms = []
    for r in recs:
        if r["event"] != "AUTH_OK":
            continue
        dt = _dt(r["ts"])
        night = dt is not None and dt.hour in NIGHT_HOURS
        foreign = _is_foreign(r["ip"])
        if night or foreign:
            why = []
            if night:
                why.append(f"gece saati ({dt.hour:02d}:xx UTC)")
            if foreign:
                why.append("ofis disi IP")
            alarms.append(nfcore.Alarm(
                timestamp=r["ts"], source=f"{source}:{r['lineno']}",
                rule_name="offhours_or_foreign", attack_technique="T1078",
                severity="medium",
                evidence=f"alisilmadik basarili giris: {', '.join(why)} user={r['user']} src_ip={r['ip']}"))
    return alarms


def rule_dormant_account_active(recs, source):
    alarms = []
    for r in recs:
        if r["event"] == "AUTH_OK" and r["user"] in DORMANT_ACCOUNTS:
            alarms.append(nfcore.Alarm(
                timestamp=r["ts"], source=f"{source}:{r['lineno']}",
                rule_name="dormant_account_active", attack_technique="T1078",
                severity="high",
                evidence=f"atil/emekli hesap aktiflesti: user={r['user']} src_ip={r['ip']}"))
    return alarms


def run_detection(primary: Optional[str] = None,
                  secondary: Optional[str] = None) -> list[dict]:
    alarms = []
    if primary:
        recs = nfcore.load(primary, parse_line)
        alarms += rule_failed_then_success(recs, primary)
        alarms += rule_offhours_or_foreign(recs, primary)
        alarms += rule_dormant_account_active(recs, primary)
    return nfcore.to_dicts(alarms)


def main(argv=None):
    p = argparse.ArgumentParser(description="Colonial Pipeline VPN tespit araci (savunma).")
    p.add_argument("--input", "-i", required=True, help="VPN/SSH auth logu")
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
