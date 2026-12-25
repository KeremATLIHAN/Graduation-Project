#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
run_all.py — NullForge toplu çalıştırıcı
========================================
Beş olayın tamamını örnek SALDIRILI ve TEMIZ veri setleri üzerinde çalıştırır,
olay başına bulgu sayısını ve kural dağılımını özetler; ayrıca kritik güvenlik
kontrolünü yapar: TEMIZ veride üretilen alarm sayısı 0 olmalıdır.

Kullanım:
  python run_all.py            # özet tablo
  python run_all.py --rules    # kural dağılımını da göster

Çıkış kodu: herhangi bir temiz veri 0'dan fazla alarm üretirse 1, aksi halde 0.
"""
from __future__ import annotations

import argparse
import os
from collections import Counter

import detector
import equifax_detector as eq
import mirai_detector as mi
import colonial_detector as co
import heartbleed_detector as hb

SD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_data")


def _p(*parts):
    return os.path.join(SD, *parts)


# (ad, saldırı taraması, temiz taraması)
EVENTS = [
    ("Log4Shell",
     lambda: detector.run_detection(_p("attack_access.log"), _p("attack_conn.log")),
     lambda: detector.run_detection(_p("clean_access.log"), _p("clean_conn.log"))),
    ("Equifax",
     lambda: eq.run_detection(_p("equifax_requests.log"), _p("equifax_proc.log")),
     lambda: eq.run_detection(_p("equifax_clean_requests.log"), _p("equifax_clean_proc.log"))),
    ("Mirai",
     lambda: mi.run_detection(_p("mirai_telnet.log")),
     lambda: mi.run_detection(_p("mirai_clean.log"))),
    ("Colonial",
     lambda: co.run_detection(_p("colonial_auth.log")),
     lambda: co.run_detection(_p("colonial_clean.log"))),
    ("Heartbleed",
     lambda: hb.run_detection(_p("heartbleed_attack.pcap")),
     lambda: hb.run_detection(_p("heartbleed_clean.pcap"))),
]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="NullForge — tüm olayları çalıştır ve özetle.")
    ap.add_argument("--rules", action="store_true", help="kural dağılımını da göster")
    args = ap.parse_args(argv)

    print(f"{'Olay':<12}{'Saldırılı':>10}{'Temiz':>8}   Durum")
    print("-" * 44)
    total, clean_ok = 0, True
    rows = []
    for name, atk_fn, clean_fn in EVENTS:
        atk = atk_fn()
        clean = clean_fn()
        total += len(atk)
        ok = len(clean) == 0
        clean_ok = clean_ok and ok
        mark = "✓" if ok else "✗ YANLIŞ POZİTİF!"
        print(f"{name:<12}{len(atk):>10}{len(clean):>8}   {mark}")
        rows.append((name, atk))
    print("-" * 44)
    print(f"{'TOPLAM':<12}{total:>10}{0:>8}")

    if args.rules:
        print("\nKural dağılımı (saldırılı veri):")
        for name, atk in rows:
            rc = dict(Counter(a["rule_name"] for a in atk))
            print(f"  {name:<12} {rc}")

    print()
    if clean_ok:
        print(f"SONUÇ: {total} bulgu, temiz veride 0 yanlış pozitif. ✓")
        return 0
    print("SONUÇ: Temiz veride yanlış pozitif var! ✗")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
