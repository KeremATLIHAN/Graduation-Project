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


def build_attack(path: str) -> None:
    base = 1396915200  # 2014-04-08 00:00:00 UTC (Heartbleed günü)
    pkts = []
    # Flow A — tarayıcı: EL SIKIŞMA YOK, dogrudan heartbeat (pre-handshake)
    pkts.append((base + 1,
                 _eth_ip_tcp("198.51.100.200", "10.0.0.5", 50001, 443,
                             heartbeat(declared_len=40, payload=b"A" * 40))))
    # Flow B — saldırgan: el sıkışma + ardından 5 OVERSIZED heartbeat (flood)
    pkts.append((base + 10,
                 _eth_ip_tcp("203.0.113.66", "10.0.0.5", 50010, 443, handshake_stub(b"CH"))))
    pkts.append((base + 11,
                 _eth_ip_tcp("10.0.0.5", "203.0.113.66", 443, 50010, handshake_stub(b"SH"))))
    for i in range(5):
        pkts.append((base + 12 + i * 3,
                     _eth_ip_tcp("203.0.113.66", "10.0.0.5", 50010, 443,
                                 heartbeat(declared_len=0x4000, payload=b""))))  # 16384 > ~16
    write_pcap(path, pkts)


def build_clean(path: str) -> None:
    base = 1396915200
    pkts = []
    # Normal TLS oturumu: el sıkışma + ölçülü, DOĞRU uzunlukta heartbeat'ler
    pkts.append((base + 1,
                 _eth_ip_tcp("198.51.100.21", "10.0.0.5", 51000, 443, handshake_stub(b"CH"))))
    pkts.append((base + 2,
                 _eth_ip_tcp("10.0.0.5", "198.51.100.21", 443, 51000, handshake_stub(b"SH"))))
    payload = b"keepalive-01"
    pkts.append((base + 30,
                 _eth_ip_tcp("198.51.100.21", "10.0.0.5", 51000, 443,
                             heartbeat(declared_len=len(payload), payload=payload))))
    payload2 = b"keepalive-02"
    pkts.append((base + 120,
                 _eth_ip_tcp("198.51.100.21", "10.0.0.5", 51000, 443,
                             heartbeat(declared_len=len(payload2), payload=payload2))))
    write_pcap(path, pkts)


def main():
    sd = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sample_data")
    os.makedirs(sd, exist_ok=True)
    build_attack(os.path.join(sd, "heartbleed_attack.pcap"))
    build_clean(os.path.join(sd, "heartbleed_clean.pcap"))
    print("Uretildi: sample_data/heartbleed_attack.pcap, sample_data/heartbleed_clean.pcap")


if __name__ == "__main__":
    main()
