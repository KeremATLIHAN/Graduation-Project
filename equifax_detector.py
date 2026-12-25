#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
equifax_detector.py — Equifax / Apache Struts 2 OGNL (CVE-2017-5638)
===================================================================
SAVUNMA aracı. Struts 2 Jakarta Multipart ayrıştırıcısındaki açık, saldırganın
`Content-Type` başlığına yerleştirdiği OGNL ifadesinin SUNUCUDA çalışmasına
izin veriyordu. Equifax olayında ~147 milyon kişinin verisi sızdı.

Veri kaynakları
---------------
1. İstek logu   -> --input : <iso_time> <ip> <method> <path> <status> "<content_type>"
2. Süreç logu   -> --proc  : <iso_time> <parent_proc> <child_proc> "<cmdline>"

Kurallar (3)
------------
  1) ognl_signature       -> İMZA     (T1190): Content-Type'ta OGNL ifadesi (%{...}, (#...))
  2) ognl_scan            -> EŞİK      (T1190): tek IP'den kısa sürede çok OGNL isteği
  3) web_process_exec     -> DAVRANIŞ  (T1059): web sürecinden (java/tomcat) komut/shell

Kullanım
--------
  python equifax_detector.py --input sample_data/equifax_requests.log --proc sample_data/equifax_proc.log --pretty
"""
from __future__ import annotations

import argparse
import re
import sys
from datetime import datetime, timezone
from typing import Optional

import nfcore

EVENT = {
    "key": "equifax",
    "name": "Equifax — Struts 2 OGNL",
    "cve": "CVE-2017-5638",
    "technique": "T1190",
    "primary_label": "İstek logu (Content-Type)",
    "secondary_label": "Süreç logu (opsiyonel)",
}

# OGNL ifadesinin varlığı (gecerli bir Content-Type asla boyle olmaz)
_OGNL_MARK = ("%{", "(#", "#_memberaccess", "ognl")
# Dogrudan RCE belirten tokenlar -> daha yuksek onem
_RCE_TOKENS = ("@java.lang.runtime@", "processbuilder", "getruntime",
               "#cmd", ".exec(", "/bin/", "cmd.exe")

_WEB_PROCS = {"java", "tomcat", "catalina", "jsvc", "httpd", "nginx", "w3wp"}
_SUSPICIOUS_CMD = ("sh", "bash", "/bin/sh", "cmd", "cmd.exe", "powershell",
                   "whoami", "id", "uname", "curl", "wget", "nc", "netcat",
                   "/etc/passwd", "cat ")

_REQ_RE = re.compile(
    r'^(?P<ts>\S+)\s+(?P<ip>\S+)\s+(?P<method>\S+)\s+(?P<path>\S+)\s+'
    r'(?P<status>\d{3})\s+"(?P<ct>.*)"\s*$')
_PROC_RE = re.compile(
    r'^(?P<ts>\S+)\s+(?P<parent>\S+)\s+(?P<child>\S+)\s+"(?P<cmd>.*)"\s*$')


def _dt(ts: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def parse_request(line: str) -> Optional[dict]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    m = _REQ_RE.match(line)
    if not m:
        return None
    d = m.groupdict()
    d["raw"] = line
    return d


def parse_proc(line: str) -> Optional[dict]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    m = _PROC_RE.match(line)
    if not m:
        return None
    d = m.groupdict()
    d["raw"] = line
    return d


def _is_ognl(ct: str) -> bool:
    low = ct.lower()
    return any(t in low for t in _OGNL_MARK)


# ---- Kurallar --------------------------------------------------------------

def rule_ognl_signature(reqs, source):
    alarms = []
    for r in reqs:
        if _is_ognl(r["ct"]):
            low = r["ct"].lower()
            sev = "critical" if any(t in low for t in _RCE_TOKENS) else "high"
            alarms.append(nfcore.Alarm(
                timestamp=r["ts"], source=f"{source}:{r['lineno']}",
                rule_name="ognl_signature", attack_technique="T1190",
                severity=sev,
                evidence=f"Content-Type={r['ct']!r} {r['method']} {r['path']} src_ip={r['ip']}"))
    return alarms


def rule_ognl_scan(reqs, source, threshold=4, window_s=120):
    by_ip = {}
    for r in reqs:
        if _is_ognl(r["ct"]):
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
                rule_name="ognl_scan", attack_technique="T1190", severity="medium",
                evidence=f"src_ip={ip} {len(rs)} OGNL istegi <= {window_s}s (esik={threshold})"))
    return alarms


def rule_web_process_exec(procs, source):
    alarms = []
    for p in procs:
        parent = p["parent"].lower()
        blob = (p["child"] + " " + p["cmd"]).lower()
        if parent in _WEB_PROCS and any(t in blob for t in _SUSPICIOUS_CMD):
            alarms.append(nfcore.Alarm(
                timestamp=p["ts"], source=f"{source}:{p['lineno']}",
                rule_name="web_process_exec", attack_technique="T1059",
                severity="critical",
                evidence=f"{p['parent']} -> {p['child']} : {p['cmd']!r} (web surecinden komut)"))
    return alarms


def run_detection(primary: Optional[str] = None,
                  secondary: Optional[str] = None) -> list[dict]:
    alarms = []
    if primary:
        reqs = nfcore.load(primary, parse_request)
        alarms += rule_ognl_signature(reqs, primary)
        alarms += rule_ognl_scan(reqs, primary)
    if secondary:
        procs = nfcore.load(secondary, parse_proc)
        alarms += rule_web_process_exec(procs, secondary)
    return nfcore.to_dicts(alarms)


def main(argv=None):
    p = argparse.ArgumentParser(description="Equifax/Struts2 OGNL tespit araci (savunma).")
    p.add_argument("--input", "-i", help="Istek logu (Content-Type iceren)")
    p.add_argument("--proc", "-p", help="Surec logu (opsiyonel)")
    p.add_argument("--out", "-o")
    p.add_argument("--pretty", action="store_true")
    a = p.parse_args(argv)
    if not a.input and not a.proc:
        p.error("en az bir kaynak: --input ve/veya --proc")
    alarms = nfcore.run_or_exit(lambda: run_detection(a.input, a.proc))
    if a.out:
        nfcore.write_json(alarms, a.out)
    nfcore.print_pretty(alarms) if a.pretty else nfcore.jsonl(alarms)
    print(f"\n[ozet] {len(alarms)} alarm.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
