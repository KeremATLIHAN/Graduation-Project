#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
heartbleed_detector.py — Heartbleed / OpenSSL TLS Heartbeat (CVE-2014-0160)
==========================================================================
SAVUNMA aracı. Bir .pcap dosyasını SAF PYTHON ile (scapy/dpkt YOK) ayrıştırır:
Ethernet -> IPv4 -> TCP -> TLS kayıt -> Heartbeat mesajı. Heartbleed'in izi,
heartbeat isteğinde BİLDİRİLEN yük uzunluğunun pakette GERÇEKTEN bulunan
yükten büyük olmasıdır (sunucu belleğinden fazlasını okur).

Veri kaynağı
------------
--input : .pcap dosyası (libpcap formatı)

Kurallar (3)
------------
  1) oversized_heartbeat     -> ANOMALİ/İMZA (T1190): bildirilen_uzunluk > gerçek_yük
  2) heartbeat_flood         -> EŞİK         (T1190): tek akıştan kısa sürede çok heartbeat
  3) pre_handshake_heartbeat -> DAVRANIŞ     (T1190): el sıkışma tamamlanmadan heartbeat

Kullanım
--------
  python heartbleed_detector.py --input sample_data/heartbleed_attack.pcap --pretty
"""
from __future__ import annotations

import argparse
import socket
import struct
import sys
from datetime import datetime, timezone
from typing import Optional

import nfcore

EVENT = {
    "key": "heartbleed",
    "name": "Heartbleed — TLS Heartbeat",
    "cve": "CVE-2014-0160",
    "technique": "T1190",
    "primary_label": "pcap dosyası (.pcap)",
    "secondary_label": "",
    "has_secondary": False,
}

TLS_HANDSHAKE = 22
TLS_HEARTBEAT = 24


def _iso(ts_sec: float) -> str:
    return datetime.fromtimestamp(ts_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Pcap okuma (saf Python)
# ---------------------------------------------------------------------------

def read_pcap(path: str):
    """libpcap dosyasını okuyup (ts_sec, paket_baytları) üretir."""
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        magic = gh[:4]
        if magic == b"\xa1\xb2\xc3\xd4":      # big-endian
            endian = ">"
        elif magic == b"\xd4\xc3\xb2\xa1":    # little-endian
            endian = "<"
        else:
            raise ValueError("Gecersiz pcap dosyasi (magic uyusmuyor)")
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                break
            ts_sec, ts_usec, incl_len, _orig = struct.unpack(endian + "IIII", rec)
            data = f.read(incl_len)
            if len(data) < incl_len:
                break
            yield ts_sec + ts_usec / 1_000_000, data


def _parse_tls_records(payload: bytes):
    """TCP yükündeki ardışık TLS kayıtlarını çözer -> (content_type, record_data)."""
    i, n = 0, len(payload)
    while i + 5 <= n:
        ctype = payload[i]
        length = int.from_bytes(payload[i + 3:i + 5], "big")
        rec_data = payload[i + 5:i + 5 + length]
        if ctype not in (20, 21, 22, 23, 24):   # gecerli TLS content type degil -> dur
            break
        yield ctype, rec_data
        i += 5 + length


def extract_events(path: str) -> list[dict]:
    """Pcap'ten TLS olaylarını (heartbeat / handshake) yapısal listeye çıkarır."""
    events = []
    for ts, pkt in read_pcap(path):
        if len(pkt) < 14 or pkt[12:14] != b"\x08\x00":   # IPv4 degil
            continue
        ihl = (pkt[14] & 0x0F) * 4
        if pkt[23] != 6:                                  # TCP degil
            continue
        src_ip = socket.inet_ntoa(pkt[26:30])
        dst_ip = socket.inet_ntoa(pkt[30:34])
        tcp_off = 14 + ihl
        if len(pkt) < tcp_off + 20:
            continue
        sport, dport = struct.unpack(">HH", pkt[tcp_off:tcp_off + 4])
        data_off = ((pkt[tcp_off + 12] >> 4) & 0x0F) * 4
        payload = pkt[tcp_off + data_off:]
        # Yon bagimsiz akis kimligi (iki uc noktanin kumesi)
        flow = frozenset({(src_ip, sport), (dst_ip, dport)})
        for ctype, rec in _parse_tls_records(payload):
            e = {"ts": ts, "ts_str": _iso(ts), "flow": flow,
                 "src_ip": src_ip, "src_port": sport,
                 "dst_ip": dst_ip, "dst_port": dport, "ctype": ctype}
            if ctype == TLS_HEARTBEAT and len(rec) >= 3:
                e["hb_type"] = rec[0]
                e["declared"] = int.from_bytes(rec[1:3], "big")
                e["available"] = len(rec) - 3   # hb_type(1)+len(2) dusuldu
            events.append(e)
    return events


# ---------------------------------------------------------------------------
# Kurallar
# ---------------------------------------------------------------------------

def rule_oversized_heartbeat(events, source):
    alarms = []
    for e in events:
        if e["ctype"] == TLS_HEARTBEAT and "declared" in e and e["declared"] > e["available"]:
            alarms.append(nfcore.Alarm(
                timestamp=e["ts_str"], source=source,
                rule_name="oversized_heartbeat", attack_technique="T1190",
                severity="critical",
                evidence=(f"heartbeat bildirilen={e['declared']}B > gercek={e['available']}B "
                          f"{e['src_ip']}:{e['src_port']} -> {e['dst_ip']}:{e['dst_port']} "
                          f"(bellek sizintisi / Heartbleed)")))
    return alarms


def rule_heartbeat_flood(events, source, threshold=4, window_s=60):
    by_src = {}
    for e in events:
        if e["ctype"] == TLS_HEARTBEAT:
            by_src.setdefault(e["src_ip"], []).append(e)
    alarms = []
    for ip, es in by_src.items():
        times = sorted(x["ts"] for x in es)
        hit = len(es) >= threshold and any(
            sum(1 for t in times if 0 <= t - s <= window_s) >= threshold for s in times)
        if hit:
            alarms.append(nfcore.Alarm(
                timestamp=es[0]["ts_str"], source=f"{source} (toplu)",
                rule_name="heartbeat_flood", attack_technique="T1190", severity="medium",
                evidence=f"src_ip={ip} {len(es)} heartbeat <= {window_s}s (esik={threshold})"))
    return alarms


def rule_pre_handshake_heartbeat(events, source):
    # Her akis icin ilk el sikisma zamani
    first_hs = {}
    for e in events:
        if e["ctype"] == TLS_HANDSHAKE:
            first_hs[e["flow"]] = min(first_hs.get(e["flow"], e["ts"]), e["ts"])
    alarms = []
    for e in events:
        if e["ctype"] != TLS_HEARTBEAT:
            continue
        hs = first_hs.get(e["flow"])
        if hs is None or e["ts"] < hs:   # el sikisma yok ya da heartbeat once gelmis
            alarms.append(nfcore.Alarm(
                timestamp=e["ts_str"], source=source,
                rule_name="pre_handshake_heartbeat", attack_technique="T1190",
                severity="high",
                evidence=(f"el sikisma tamamlanmadan heartbeat "
                          f"{e['src_ip']}:{e['src_port']} -> {e['dst_ip']}:{e['dst_port']}")))
    return alarms


def run_detection(primary: Optional[str] = None,
                  secondary: Optional[str] = None) -> list[dict]:
    alarms = []
    if primary:
        events = extract_events(primary)
        alarms += rule_oversized_heartbeat(events, primary)
        alarms += rule_heartbeat_flood(events, primary)
        alarms += rule_pre_handshake_heartbeat(events, primary)
    return nfcore.to_dicts(alarms)


def main(argv=None):
    p = argparse.ArgumentParser(description="Heartbleed pcap tespit araci (savunma).")
    p.add_argument("--input", "-i", required=True, help="pcap dosyasi")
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
