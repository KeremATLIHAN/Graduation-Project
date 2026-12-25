#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fake_ldap_listener.py — Pasif LDAP/RMI "gozlemci"
=================================================
Bu betik SALDIRGAN ARACI DEGILDIR. Hicbir payload/kod servis etmez.
Yalnizca belirtilen portlara gelen TCP baglantilarini kabul edip
hemen kapatir ve her baglantiyi conn.log formatinda kaydeder:

    <iso_time> <proc> <src_ip> <dst_ip> <dst_port> <proto>

Boylece zafiyetli uygulamanin sömürü sonrasi yaptigi "callback" (geri cagri)
davranisi gercek bir log satirina donusur ve detector.py'nin
'outbound_ldap_rmi' kurali bunu yakalar.

Not: Kaynak IP uygulama konteynerinin IP'sidir. Gercek dunyada bu kayit
NetFlow/conntrack/Zeek conn.log'dan uretilir; burada lab icin basitlestirdik.
"""

import socket
import threading
from datetime import datetime, timezone

LISTEN_PORTS = [1389, 389, 1099]   # LDAP ve RMI
OUT_FILE = "/out/conn.log"
APP_PROC = "java"                  # kaynak surec etiketi (lab varsayimi)


def _log(src_ip: str, dst_port: int) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # kendi IP'mizi hedef (dst) olarak yaziyoruz; kaynak = uygulama IP'si
    my_ip = socket.gethostbyname(socket.gethostname())
    line = f"{ts} {APP_PROC} {src_ip} {my_ip} {dst_port} TCP\n"
    print("[callback]", line.strip(), flush=True)
    try:
        with open(OUT_FILE, "a", encoding="utf-8") as f:
            f.write(line)
    except OSError as e:
        print("[uyari] conn.log yazilamadi:", e, flush=True)


def serve(port: int) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    print(f"[dinleniyor] :{port}", flush=True)
    while True:
        conn, addr = s.accept()
        _log(addr[0], port)
        try:
            conn.close()   # payload YOK — hemen kapat
        except OSError:
            pass


def main() -> None:
    # conn.log basligi
    try:
        with open(OUT_FILE, "a", encoding="utf-8") as f:
            f.write("# <iso_time> <proc> <src_ip> <dst_ip> <dst_port> <proto>\n")
    except OSError:
        pass
    for p in LISTEN_PORTS:
        threading.Thread(target=serve, args=(p,), daemon=True).start()
    threading.Event().wait()   # sonsuza dek calis


if __name__ == "__main__":
    main()
