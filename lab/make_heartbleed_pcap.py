#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
make_heartbleed_pcap.py — Heartbleed (CVE-2014-0160) için örnek pcap üretici
===========================================================================
SAVUNMA/EĞİTİM aracı. Gerçek bir sunucuya saldırmaz; yalnızca tespit aracını
test etmek için GEÇERLİ bir .pcap dosyasını elle (saf Python, ek kütüphane yok)
oluşturur. Üretilen trafik yapay/laboratuvar verisidir.

Heartbleed'in özü: TLS Heartbeat isteğinde BİLDİRİLEN yük uzunluğu, pakette
GERÇEKTEN bulunan yükten büyük olabilir. Zafiyetli sunucu farkı kendi
belleğinden okuyup geri yollar (bellek sızıntısı). Biz bu "bildirilen > gerçek"
anomalisini pcap'ten yakalayacağız.

Üretir:
  sample_data/heartbleed_attack.pcap  (pre-handshake + oversized + flood)
  sample_data/heartbleed_clean.pcap   (normal heartbeat'ler)
"""
from __future__ import annotations

import os
import random
import socket
import struct

LINKTYPE_ETHERNET = 1
TLS_HANDSHAKE = 22
TLS_HEARTBEAT = 24
HB_REQUEST = 1


def tls_record(content_type: int, data: bytes) -> bytes:
    """TLS kaydı: type(1) + version(2=0x0303) + length(2) + data."""
    return bytes([content_type]) + b"\x03\x03" + struct.pack(">H", len(data)) + data


def heartbeat(declared_len: int, payload: bytes = b"", padding: int = 16) -> bytes:
    """
    Heartbeat mesajı: hb_type(1) + payload_length(2) + payload + padding.
    declared_len GERÇEK payload'dan büyük verilirse Heartbleed sömürüsüdür.
    """
    data = bytes([HB_REQUEST]) + struct.pack(">H", declared_len) + payload + (b"\x00" * padding)
    return tls_record(TLS_HEARTBEAT, data)


def handshake_stub(tag: bytes) -> bytes:
    """Basit bir el sıkışma kaydı (ClientHello/ServerHello yerine dolgu)."""
    return tls_record(TLS_HANDSHAKE, tag + b"\x00" * 24)


def _eth_ip_tcp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    eth = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + b"\x08\x00"
    total_len = 20 + 20 + len(payload)
    ip = struct.pack(">BBHHHBBH4s4s",
                     0x45, 0, total_len, 0x1234, 0x4000, 64, 6, 0,
                     socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    tcp = struct.pack(">HHIIBBHHH",
                      sport, dport, 1000, 2000, 0x50, 0x18, 65535, 0, 0)
    return eth + ip + tcp + payload


def write_pcap(path: str, packets: list[tuple[int, bytes]]) -> None:
    """packets: (ts_sec, raw_packet_bytes) listesi."""
    with open(path, "wb") as f:
        # Global header (little-endian, magic a1b2c3d4)
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET))
        for ts, pkt in packets:
            f.write(struct.pack("<IIII", ts, 0, len(pkt), len(pkt)))
            f.write(pkt)


def _benign_session(pkts, base, ip, sport, n=2):
    """Normal TLS oturumu: el sıkışma + DOĞRU uzunlukta heartbeat'ler (alarm YOK)."""
    pkts.append((base, _eth_ip_tcp(ip, "10.0.0.5", sport, 443, handshake_stub(b"CH"))))
    pkts.append((base, _eth_ip_tcp("10.0.0.5", ip, 443, sport, handshake_stub(b"SH"))))
    for k in range(n):
        pl = b"keepalive-%02d" % k
        pkts.append((base + 30 + k * 120,
                     _eth_ip_tcp(ip, "10.0.0.5", sport, 443,
                                 heartbeat(declared_len=len(pl), payload=pl))))


def build_attack(path: str) -> None:
    """Gerçekçi: iyi huylu TLS oturumları + birden çok saldırgan akışı."""
    rng = random.Random(7)
    base = 1396915200  # 2014-04-08 (Heartbleed günü)
    pkts = []
    # İyi huylu arka plan oturumları (alarm uretmemeli)
    for ci, ip in enumerate(["198.51.100.10", "198.51.100.11", "203.0.113.20", "192.0.2.15"]):
        _benign_session(pkts, base + ci, ip, 51000 + ci, n=2)
    # Tarayıcılar — EL SIKIŞMA YOK, dogrudan heartbeat (pre-handshake)
    for si, ip in enumerate(["198.51.100.200", "45.33.12.9"]):
        pkts.append((base + 1 + si,
                     _eth_ip_tcp(ip, "10.0.0.5", 50001 + si, 443,
                                 heartbeat(declared_len=40, payload=b"A" * 40))))
    # Saldırgan akışları — el sıkışma + çok sayıda OVERSIZED heartbeat (flood)
    for ai, ip in enumerate(["203.0.113.66", "91.219.236.5", "185.220.101.9", "94.102.49.190"]):
        sp = 50010 + ai
        t0 = base + 5 + ai * 4
        pkts.append((t0, _eth_ip_tcp(ip, "10.0.0.5", sp, 443, handshake_stub(b"CH"))))
        pkts.append((t0 + 1, _eth_ip_tcp("10.0.0.5", ip, 443, sp, handshake_stub(b"SH"))))
        for k in range(rng.randint(5, 9)):
            pkts.append((t0 + 2 + k * 3,
                         _eth_ip_tcp(ip, "10.0.0.5", sp, 443,
                                     heartbeat(declared_len=0x4000, payload=b""))))  # 16384 >> gerçek
    pkts.sort(key=lambda x: x[0])
    write_pcap(path, pkts)


def build_clean(path: str) -> None:
    base = 1396915200
    pkts = []
    # Yalnızca normal TLS oturumları (alarm YOK)
    for ci, ip in enumerate(["198.51.100.21", "198.51.100.22", "203.0.113.30", "192.0.2.40"]):
        _benign_session(pkts, base + ci, ip, 51000 + ci, n=3)
    pkts.sort(key=lambda x: x[0])
    write_pcap(path, pkts)


def main():
    sd = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sample_data")
    os.makedirs(sd, exist_ok=True)
    build_attack(os.path.join(sd, "heartbleed_attack.pcap"))
    build_clean(os.path.join(sd, "heartbleed_clean.pcap"))
    print("Uretildi: sample_data/heartbleed_attack.pcap, sample_data/heartbleed_clean.pcap")


if __name__ == "__main__":
    main()
