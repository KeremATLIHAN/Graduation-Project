# -*- coding: utf-8 -*-
"""
nfcore.py — NullForge ortak çekirdek
====================================
Birden fazla olay detektörünün (Equifax, Mirai, Colonial...) paylaştığı
ortak parçalar: Alarm veri yapısı, dosya yükleyici ve çıktı yardımcıları.
Böylece her detektör aynı JSON alarm formatını üretir (DRY).

Alarm JSON alanları (yönergede istenen): timestamp, source, rule_name,
attack_technique, severity, evidence.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, asdict
from typing import Callable, Optional


@dataclass
class Alarm:
    timestamp: str
    source: str
    rule_name: str
    attack_technique: str   # MITRE ATT&CK teknik kimliği
    severity: str           # low | medium | high | critical
    evidence: str


SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def load(path: str, parser: Callable[[str], Optional[dict]]) -> list[dict]:
    """Dosyayı satır satır okuyup parser ile ayrıştırır; satır no ekler."""
    out = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, start=1):
            rec = parser(line)
            if rec is not None:
                rec["lineno"] = lineno
                out.append(rec)
    return out


def to_dicts(alarms: list[Alarm]) -> list[dict]:
    out = [asdict(a) for a in alarms]
    out.sort(key=lambda a: a["timestamp"])
    return out


def print_pretty(alarms: list[dict]) -> None:
    for a in sorted(alarms, key=lambda x: SEV_ORDER.get(x["severity"], 9)):
        print(f"[{a['severity'].upper():8}] {a['rule_name']:22} "
              f"{a['attack_technique']}  {a['timestamp']}")
        print(f"           kaynak : {a['source']}")
        print(f"           kanit  : {a['evidence']}")
        print()


def write_json(alarms: list[dict], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(alarms, f, ensure_ascii=False, indent=2)


def jsonl(alarms: list[dict]) -> None:
    for a in alarms:
        print(json.dumps(a, ensure_ascii=False))


def run_or_exit(fn: Callable[[], list]) -> list:
    """Tarama fonksiyonunu calistirir; girdi hatalarini traceback yerine
    kisa, okunabilir bir mesaja cevirip 2 koduyla cikar (CLI dostlugu)."""
    try:
        return fn()
    except FileNotFoundError as e:
        print(f"[hata] dosya bulunamadi: {e.filename}", file=sys.stderr)
    except IsADirectoryError as e:
        print(f"[hata] bu bir klasor, dosya degil: {e.filename}", file=sys.stderr)
    except (ValueError, OSError) as e:
        print(f"[hata] girdi okunamadi/gecersiz: {e}", file=sys.stderr)
    raise SystemExit(2)
