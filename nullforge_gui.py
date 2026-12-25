#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nullforge_gui.py — NullForge · Çok Olaylı Tespit Paneli (PySide6)
================================================================
Bu arayuz 4 SAVUNMA detektorunu tek panelde toplar:
  - Log4Shell  (detector.py)
  - Equifax    (equifax_detector.py)
  - Mirai      (mirai_detector.py)
  - Colonial   (colonial_detector.py)

Hicbir saldiri yapmaz; log dosyalarini okuyup ilgili olayin run_detection()
fonksiyonuyla JSON alarm uretir ve NullForge temasinda gosterir.

Sol bar = OLAY SECICI. Secilen olaya gore giris alanlari ve detektor degisir.

Calistirma:
    pip install PySide6
    python nullforge_gui.py
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QPainter, QBrush, QPixmap, QLinearGradient
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QLabel, QPushButton, QFrame,
    QHBoxLayout, QVBoxLayout, QGridLayout, QFileDialog, QTableWidget,
    QTableWidgetItem, QHeaderView, QTextEdit, QLineEdit,
    QAbstractItemView, QMessageBox,
)

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

# 4 olayin detektor modulleri
import detector            # Log4Shell
import equifax_detector
import mirai_detector
import colonial_detector
import heartbleed_detector

SD = os.path.join(ROOT, "sample_data")

# Olay kayit defteri: sol bardaki secici bunu kullanir
EVENTS = [
    {"key": "log4shell", "name": "Log4Shell", "cve": "CVE-2021-44228",
     "technique": "T1190", "run": detector.run_detection,
     "primary_label": "HTTP erişim logu", "secondary_label": "Giden bağlantı logu",
     "has_secondary": True,
     "samples": (os.path.join(SD, "attack_access.log"), os.path.join(SD, "attack_conn.log"))},
    {"key": "equifax", "name": "Equifax (Struts)", "cve": "CVE-2017-5638",
     "technique": "T1190", "run": equifax_detector.run_detection,
     "primary_label": "İstek logu (Content-Type)", "secondary_label": "Süreç logu",
     "has_secondary": True,
     "samples": (os.path.join(SD, "equifax_requests.log"), os.path.join(SD, "equifax_proc.log"))},
    {"key": "mirai", "name": "Mirai (IoT)", "cve": "Telnet botnet",
     "technique": "T1110", "run": mirai_detector.run_detection,
     "primary_label": "Telnet auth logu", "secondary_label": "",
     "has_secondary": False,
     "samples": (os.path.join(SD, "mirai_telnet.log"), None)},
    {"key": "colonial", "name": "Colonial (VPN)", "cve": "Valid Accounts",
     "technique": "T1078", "run": colonial_detector.run_detection,
     "primary_label": "VPN/SSH auth logu", "secondary_label": "",
     "has_secondary": False,
     "samples": (os.path.join(SD, "colonial_auth.log"), None)},
    {"key": "heartbleed", "name": "Heartbleed (TLS)", "cve": "CVE-2014-0160",
     "technique": "T1190", "run": heartbleed_detector.run_detection,
     "primary_label": "pcap dosyası (.pcap)", "secondary_label": "",
     "has_secondary": False,
     "samples": (os.path.join(SD, "heartbleed_attack.pcap"), None)},
]

# Tema
BG, PANEL, PANEL2, BORDER = "#0c0e12", "#15181e", "#1b1f27", "#262b34"
TEXT, MUTED, ACCENT, ACCENT2 = "#e7eaf0", "#8a93a3", "#ff6a1a", "#ff9142"
SEV_STYLE = {
    "critical": ("#3a1416", "#ff5c62"), "high": ("#3a2410", "#ff9f45"),
    "medium": ("#37330f", "#ffd84d"), "low": ("#102838", "#5cb3ff"),
}
RULE_LABEL = {
    # Log4Shell
    "jndi_signature": "JNDI İmza", "jndi_obfuscation": "JNDI Gizleme",
    "jndi_burst": "JNDI Tarama (eşik)", "outbound_ldap_rmi": "Giden LDAP/RMI",
    # Equifax
    "ognl_signature": "OGNL İmza", "ognl_scan": "OGNL Tarama (eşik)",
    "web_process_exec": "Web Süreç Komutu",
    # Mirai
    "default_creds": "Varsayılan Kimlik", "telnet_bruteforce": "Telnet Brute Force",
    "post_login_download": "Giriş Sonrası İndirme",
    # Colonial
    "failed_then_success": "Başarısız→Başarılı", "offhours_or_foreign": "Gece/Ofis Dışı",
    "dormant_account_active": "Atıl Hesap Aktif",
    # Heartbleed
    "oversized_heartbeat": "Aşırı Boy Heartbeat", "heartbeat_flood": "Heartbeat Seli",
    "pre_handshake_heartbeat": "El Sıkışma Öncesi Heartbeat",
}

# ATT&CK teknik kimliği -> okunabilir ad
TECH_NAMES = {
    "T1190": "Exploit Public-Facing Application",
    "T1059": "Command and Scripting Interpreter",
    "T1110": "Brute Force",
    "T1078": "Valid Accounts",
    "T1078.001": "Default Accounts",
    "T1105": "Ingress Tool Transfer",
    "T1133": "External Remote Services",
}

# Her kural için: ne yakalar + önerilen aksiyon (müdahale)
RULE_INFO = {
    "jndi_signature": ("HTTP alanlarında açık ${jndi:...} kalıbı — Log4Shell sömürü denemesi.",
                       "Kaynak IP'yi engelle; Log4j'yi yamalı sürüme güncelle / formatMsgNoLookups=true."),
    "jndi_obfuscation": ("Gizlenmiş/encode edilmiş JNDI (lookup/URL-encode) — imza atlatma denemesi.",
                         "Gizleme çözülerek yakalandı; kaynağı engelle, WAF kurallarını bu varyantlarla güncelle."),
    "jndi_burst": ("Tek IP'den kısa sürede çok sayıda JNDI isteği — otomatik tarama.",
                   "IP'yi hız-sınırla/engelle; taramanın başka hedef bulup bulmadığını araştır."),
    "outbound_ldap_rmi": ("Uygulama sürecinden dışarı LDAP/RMI bağlantısı — sömürü BAŞARILI (callback).",
                          "Sunucuyu izole et; giden bağlantıları yalnızca DB/cache ile sınırla; olayı incele."),
    "ognl_signature": ("Content-Type başlığında OGNL ifadesi — Struts2 (CVE-2017-5638) sömürüsü.",
                       "Struts'u güncelle; kaynağı engelle; sunucuda komut çalışıp çalışmadığını kontrol et."),
    "ognl_scan": ("Tek IP'den kısa sürede çok OGNL isteği — tarama/kaba deneme.",
                  "IP'yi engelle; başarılı sömürü izi (süreç komutu) olup olmadığını kontrol et."),
    "web_process_exec": ("Web sürecinden (java/tomcat) shell/komut başlatıldı — RCE kanıtı.",
                         "Sunucuyu izole et; adli inceleme başlat; kalıcılık ve yanal hareketi ara."),
    "default_creds": ("Bilinen varsayılan kullanıcı/parola denemesi (Mirai cred tablosu).",
                      "Varsayılan parolaları zorunlu değiştir; telnet'i kapat; cihaz envanterini gözden geçir."),
    "telnet_bruteforce": ("Tek IP'den kısa sürede çok başarısız telnet girişi — brute force.",
                          "IP'yi engelle; telnet yerine SSH+anahtar; hesap kilitleme politikası uygula."),
    "post_login_download": ("Başarılı giriş sonrası indirme/çalıştırma komutu — bulaşma aşaması.",
                            "Cihazı ağdan ayır; indirilen dosyayı analiz et; yeniden görüntüle (reflash)."),
    "failed_then_success": ("Ardışık başarısızlık sonrası başarılı giriş — kimlik tahmini başarılı.",
                            "Hesabı askıya al, parolayı sıfırla; MFA zorunlu kıl; oturumu sonlandır."),
    "offhours_or_foreign": ("Gece saati veya ofis dışı IP'den başarılı giriş — alışılmadık erişim.",
                            "Kullanıcıyla doğrula; şüpheliyse oturumu kapat; coğrafi/saat kuralı ekle."),
    "dormant_account_active": ("Uzun süredir atıl hesabın aniden aktifleşmesi.",
                               "Hesabı devre dışı bırak; sahipliğini doğrula; atıl hesapları kapat."),
    "oversized_heartbeat": ("Heartbeat'te bildirilen uzunluk > gerçek yük — Heartbleed bellek sızıntısı.",
                            "OpenSSL'i yamalı sürüme güncelle; sızmış olabilecek anahtar/çerezleri yenile."),
    "heartbeat_flood": ("Tek akıştan kısa sürede çok heartbeat — veri çekme girişimi.",
                        "Kaynağı engelle; heartbeat hız-sınırı uygula; OpenSSL'i güncelle."),
    "pre_handshake_heartbeat": ("El sıkışma tamamlanmadan heartbeat — anormal/tarama davranışı.",
                                "Kaynağı engelle; sunucunun yamalı olduğunu doğrula."),
}


def make_logo(size=40):
    pm = QPixmap(size, size); pm.fill(Qt.transparent)
    p = QPainter(pm); p.setRenderHint(QPainter.Antialiasing)
    g = QLinearGradient(0, 0, size, size)
    g.setColorAt(0, QColor(ACCENT)); g.setColorAt(1, QColor("#ff4d00"))
    p.setBrush(QBrush(g)); p.setPen(Qt.NoPen)
    p.drawRoundedRect(0, 0, size, size, 10, 10)
    p.setPen(QColor("#0c0e12")); p.setFont(QFont("Segoe UI", int(size * 0.42), QFont.Black))
    p.drawText(pm.rect(), Qt.AlignCenter, "NF"); p.end()
    return pm


def sev_badge(text):
    bg, fg = SEV_STYLE.get(text, (PANEL2, MUTED))
    lbl = QLabel(text.upper()); lbl.setAlignment(Qt.AlignCenter)
    lbl.setStyleSheet(f"background:{bg};color:{fg};border-radius:6px;padding:3px 8px;"
                      f"font-size:11px;font-weight:700;")
    return lbl


class StatTile(QFrame):
    def __init__(self, title, accent=MUTED):
        super().__init__(); self.setObjectName("tile"); self.setMinimumHeight(74)
        lay = QVBoxLayout(self); lay.setContentsMargins(16, 10, 16, 10)
        t = QLabel(title); t.setStyleSheet(f"color:{MUTED};font-size:12px;font-weight:600;")
        self.value = QLabel("0")
        self.value.setStyleSheet(f"color:{accent};font-size:24px;font-weight:800;")
        lay.addWidget(t); lay.addWidget(self.value)

    def set_value(self, v): self.value.setText(str(v))


class NullForge(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("NullForge — Çok Olaylı Tespit Paneli")
        self.resize(1300, 780)
        self.alarms = []
        self.active = EVENTS[0]
        self.nav_buttons = []

        central = QWidget(); self.setCentralWidget(central)
        root = QHBoxLayout(central); root.setContentsMargins(0, 0, 0, 0); root.setSpacing(0)
        root.addWidget(self._sidebar())
        root.addWidget(self._main_area(), 1)
        self.setStyleSheet(self._qss())
        self._select_event(0)

    # ---- Sol bar = OLAY SECICI -------------------------------------------
    def _sidebar(self):
        bar = QFrame(); bar.setObjectName("sidebar"); bar.setFixedWidth(220)
        lay = QVBoxLayout(bar); lay.setContentsMargins(16, 18, 16, 18); lay.setSpacing(6)

        row = QHBoxLayout()
        logo = QLabel(); logo.setPixmap(make_logo(38))
        name = QLabel("NULLFORGE")
        name.setStyleSheet("color:#fff;font-size:16px;font-weight:800;letter-spacing:1px;")
        row.addWidget(logo); row.addWidget(name); row.addStretch()
        lay.addLayout(row)

        cap = QLabel("OLAYLAR")
        cap.setStyleSheet(f"color:{MUTED};font-size:11px;font-weight:700;letter-spacing:1px;margin-top:14px;")
        lay.addWidget(cap)

        for i, ev in enumerate(EVENTS):
            b = QPushButton(f"  ⚡  {ev['name']}")
            b.setObjectName("nav"); b.setCursor(Qt.PointingHandCursor); b.setCheckable(True)
            b.clicked.connect(lambda _=False, idx=i: self._select_event(idx))
            self.nav_buttons.append(b)
            lay.addWidget(b)

        lay.addStretch()
        self.side_foot = QLabel("")
        self.side_foot.setStyleSheet(f"color:{MUTED};font-size:11px;")
        self.side_foot.setWordWrap(True)
        lay.addWidget(self.side_foot)
        return bar

    def _main_area(self):
        w = QFrame(); w.setObjectName("content")
        outer = QVBoxLayout(w); outer.setContentsMargins(22, 18, 22, 18); outer.setSpacing(14)

        title = QLabel("NULLFORGE")
        title.setStyleSheet("color:#fff;font-size:28px;font-weight:900;letter-spacing:4px;")
        title.setAlignment(Qt.AlignCenter)
        self.subtitle = QLabel("")
        self.subtitle.setStyleSheet(f"color:{MUTED};font-size:13px;")
        self.subtitle.setAlignment(Qt.AlignCenter)
        outer.addWidget(title); outer.addWidget(self.subtitle)

        outer.addWidget(self._input_card())
        outer.addLayout(self._stats_row())

        body = QHBoxLayout(); body.setSpacing(16)
        body.addWidget(self._findings_card(), 3)
        body.addWidget(self._details_card(), 2)
        outer.addLayout(body, 1)
        return w

    def _input_card(self):
        card = QFrame(); card.setObjectName("card")
        lay = QGridLayout(card); lay.setContentsMargins(18, 14, 18, 14); lay.setHorizontalSpacing(12)
        self.in_head = QLabel("◉  Veri Kaynağı")
        self.in_head.setStyleSheet(f"color:{TEXT};font-size:14px;font-weight:700;")
        lay.addWidget(self.in_head, 0, 0, 1, 4)

        self.p_edit = QLineEdit(); self.s_edit = QLineEdit()
        self.p_btn = QPushButton("Seç…"); self.p_btn.setObjectName("ghost")
        self.p_btn.clicked.connect(lambda: self._pick(self.p_edit))
        self.s_btn = QPushButton("Seç…"); self.s_btn.setObjectName("ghost")
        self.s_btn.clicked.connect(lambda: self._pick(self.s_edit))
        lay.addWidget(self.p_edit, 1, 0, 1, 2); lay.addWidget(self.p_btn, 1, 2)
        lay.addWidget(self.s_edit, 2, 0, 1, 2); lay.addWidget(self.s_btn, 2, 2)

        sample = QPushButton("Örnek saldırı verisini yükle"); sample.setObjectName("ghost")
        sample.clicked.connect(self._load_sample)
        lay.addWidget(sample, 1, 3)
        self.run_btn = QPushButton("▶  Taramayı Başlat"); self.run_btn.setObjectName("primary")
        self.run_btn.setCursor(Qt.PointingHandCursor); self.run_btn.clicked.connect(self._run)
        lay.addWidget(self.run_btn, 2, 3)
        export = QPushButton("JSON dışa aktar"); export.setObjectName("ghost")
        export.clicked.connect(self._export); lay.addWidget(export, 0, 3)
        return card

    def _stats_row(self):
        row = QHBoxLayout(); row.setSpacing(12)
        self.t_total = StatTile("Toplam Alarm", ACCENT)
        self.t_crit = StatTile("Critical", SEV_STYLE["critical"][1])
        self.t_high = StatTile("High", SEV_STYLE["high"][1])
        self.t_med = StatTile("Medium", SEV_STYLE["medium"][1])
        self.t_low = StatTile("Low", SEV_STYLE["low"][1])
        self.t_rules = StatTile("Tetiklenen Kural", TEXT)
        for t in (self.t_total, self.t_crit, self.t_high, self.t_med, self.t_low, self.t_rules):
            row.addWidget(t)
        return row

    def _findings_card(self):
        card = QFrame(); card.setObjectName("card")
        lay = QVBoxLayout(card); lay.setContentsMargins(16, 14, 16, 14)
        self.find_head = QLabel("🐞  Bulgular (0)")
        self.find_head.setStyleSheet(f"color:{TEXT};font-size:15px;font-weight:700;")
        lay.addWidget(self.find_head)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["#", "Zaman", "Kural", "Önem", "Kaynak"])
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setShowGrid(False)
        hh = self.table.horizontalHeader()
        for c in range(4):
            hh.setSectionResizeMode(c, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.Stretch)
        self.table.itemSelectionChanged.connect(self._show_detail)
        lay.addWidget(self.table)
        return card

    def _details_card(self):
        card = QFrame(); card.setObjectName("card")
        lay = QVBoxLayout(card); lay.setContentsMargins(16, 14, 16, 14)
        h = QLabel("📄  Kanıt / Detay")
        h.setStyleSheet(f"color:{TEXT};font-size:15px;font-weight:700;")
        lay.addWidget(h)
        self.d_badge = sev_badge("low"); self.d_badge.setVisible(False)
        self.d_rule = QLabel("—"); self.d_rule.setStyleSheet("color:#fff;font-size:16px;font-weight:800;")
        brow = QHBoxLayout(); brow.addWidget(self.d_badge); brow.addWidget(self.d_rule); brow.addStretch()
        lay.addLayout(brow)
        self.d_meta = QLabel("Bir bulgu seçin.")
        self.d_meta.setStyleSheet(f"color:{MUTED};font-size:12px;"); self.d_meta.setWordWrap(True)
        lay.addWidget(self.d_meta)

        dh = QLabel("Açıklama")
        dh.setStyleSheet(f"color:{MUTED};font-size:12px;font-weight:700;margin-top:6px;")
        lay.addWidget(dh)
        self.d_desc = QLabel("—")
        self.d_desc.setStyleSheet(f"color:{TEXT};font-size:12px;"); self.d_desc.setWordWrap(True)
        lay.addWidget(self.d_desc)

        ah = QLabel("Önerilen aksiyon")
        ah.setStyleSheet(f"color:{MUTED};font-size:12px;font-weight:700;margin-top:6px;")
        lay.addWidget(ah)
        self.d_action = QLabel("—")
        self.d_action.setStyleSheet(f"color:{ACCENT2};font-size:12px;"); self.d_action.setWordWrap(True)
        lay.addWidget(self.d_action)

        ev = QLabel("Kanıt (ham kayıt)")
        ev.setStyleSheet(f"color:{MUTED};font-size:12px;font-weight:700;margin-top:6px;")
        lay.addWidget(ev)
        self.d_evidence = QTextEdit(); self.d_evidence.setReadOnly(True); self.d_evidence.setObjectName("evidence")
        lay.addWidget(self.d_evidence, 1)
        return card

    # ---- Olay secimi -----------------------------------------------------
    def _select_event(self, idx):
        self.active = EVENTS[idx]
        for i, b in enumerate(self.nav_buttons):
            b.setChecked(i == idx)
            b.setObjectName("navActive" if i == idx else "nav")
            b.style().unpolish(b); b.style().polish(b)
        ev = self.active
        self.subtitle.setText(
            f"{ev['name']}  ·  {ev['cve']}  ·  ATT&CK {ev['technique']}  "
            f"—  Break assumptions. Forge resilience.")
        self.in_head.setText(f"◉  Veri Kaynağı — {ev['name']}")
        self.p_edit.setText(""); self.p_edit.setPlaceholderText(ev["primary_label"])
        self.s_edit.setText("")
        has2 = ev["has_secondary"]
        self.s_edit.setVisible(has2); self.s_btn.setVisible(has2)
        if has2:
            self.s_edit.setPlaceholderText(ev["secondary_label"])
        self.side_foot.setText(f"Aktif olay:\n{ev['name']}\n{ev['cve']}")
        self.alarms = []
        self.table.setRowCount(0)
        self.find_head.setText("🐞  Bulgular (0)")
        self.d_badge.setVisible(False); self.d_rule.setText("—")
        self.d_meta.setText("Bir bulgu seçin."); self.d_evidence.clear()
        self.d_desc.setText("—"); self.d_action.setText("—")
        self._update_stats()

    # ---- Islevler --------------------------------------------------------
    def _pick(self, edit):
        path, _ = QFileDialog.getOpenFileName(
            self, "Dosya seç", SD, "Log/Metin/Pcap (*.log *.txt *.pcap);;Tümü (*.*)")
        if path:
            edit.setText(path)

    def _load_sample(self):
        p, s = self.active["samples"]
        self.p_edit.setText(p or "")
        if self.active["has_secondary"] and s:
            self.s_edit.setText(s)

    def _run(self):
        primary = self.p_edit.text().strip() or None
        secondary = self.s_edit.text().strip() or None if self.active["has_secondary"] else None
        if not primary and not secondary:
            QMessageBox.warning(self, "Eksik girdi",
                                "En az bir log dosyası seçin veya örnek veriyi yükleyin.")
            return
        try:
            self.alarms = self.active["run"](primary, secondary)
        except Exception as e:
            QMessageBox.critical(self, "Hata", f"Tarama başarısız:\n{e}")
            return
        self._fill_table(); self._update_stats()

    def _fill_table(self):
        self.table.setRowCount(0)
        for i, a in enumerate(self.alarms, 1):
            r = self.table.rowCount(); self.table.insertRow(r)
            self.table.setItem(r, 0, QTableWidgetItem(str(i)))
            self.table.setItem(r, 1, QTableWidgetItem(a["timestamp"]))
            self.table.setItem(r, 2, QTableWidgetItem(RULE_LABEL.get(a["rule_name"], a["rule_name"])))
            self.table.setCellWidget(r, 3, sev_badge(a["severity"]))
            self.table.setItem(r, 4, QTableWidgetItem(a["source"]))
            self.table.item(r, 0).setData(Qt.UserRole, i - 1)
        self.find_head.setText(f"🐞  Bulgular ({len(self.alarms)})")
        if self.alarms:
            self.table.selectRow(0)

    def _show_detail(self):
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        idx = self.table.item(rows[0].row(), 0).data(Qt.UserRole)
        a = self.alarms[idx]
        bg, fg = SEV_STYLE.get(a["severity"], (PANEL2, MUTED))
        self.d_badge.setVisible(True); self.d_badge.setText(a["severity"].upper())
        self.d_badge.setStyleSheet(f"background:{bg};color:{fg};border-radius:6px;padding:3px 8px;"
                                   f"font-size:11px;font-weight:700;")
        self.d_rule.setText(RULE_LABEL.get(a["rule_name"], a["rule_name"]))
        tech = a["attack_technique"]
        tech_full = f"{tech} — {TECH_NAMES[tech]}" if tech in TECH_NAMES else tech
        self.d_meta.setText(
            f"<b>Önem:</b> {a['severity'].upper()}<br>"
            f"<b>Zaman:</b> {a['timestamp']}<br><b>Kaynak:</b> {a['source']}<br>"
            f"<b>ATT&CK:</b> {tech_full}<br><b>Kural adı:</b> {a['rule_name']}")
        desc, action = RULE_INFO.get(a["rule_name"], ("—", "—"))
        self.d_desc.setText(desc)
        self.d_action.setText("→ " + action)
        self.d_evidence.setPlainText(a["evidence"])

    def _update_stats(self):
        c = Counter(a["severity"] for a in self.alarms)
        self.t_total.set_value(len(self.alarms))
        self.t_crit.set_value(c.get("critical", 0)); self.t_high.set_value(c.get("high", 0))
        self.t_med.set_value(c.get("medium", 0)); self.t_low.set_value(c.get("low", 0))
        self.t_rules.set_value(len({a["rule_name"] for a in self.alarms}))

    def _export(self):
        if not self.alarms:
            QMessageBox.information(self, "Boş", "Önce bir tarama çalıştırın.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Alarmları kaydet", os.path.join(ROOT, f"{self.active['key']}_alarms.json"),
            "JSON (*.json)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.alarms, f, ensure_ascii=False, indent=2)
            QMessageBox.information(self, "Kaydedildi", f"{len(self.alarms)} alarm yazıldı:\n{path}")

    def _qss(self):
        return f"""
        QWidget {{ background:{BG};color:{TEXT};font-family:'Segoe UI','Inter',sans-serif;font-size:13px; }}
        #sidebar {{ background:#0a0c10;border-right:1px solid {BORDER}; }}
        #content {{ background:{BG}; }}
        #card,#tile {{ background:{PANEL};border:1px solid {BORDER};border-radius:12px; }}
        QPushButton#nav,QPushButton#navActive {{ text-align:left;padding:10px 12px;border:none;
            border-radius:8px;color:{MUTED};font-size:13px;font-weight:600; }}
        QPushButton#nav:hover {{ background:{PANEL2};color:{TEXT}; }}
        QPushButton#navActive {{ background:{PANEL2};color:{ACCENT};border-left:3px solid {ACCENT}; }}
        QPushButton#primary {{ background:{ACCENT};color:#0c0e12;border:none;border-radius:9px;
            padding:10px 18px;font-size:14px;font-weight:800; }}
        QPushButton#primary:hover {{ background:{ACCENT2}; }}
        QPushButton#ghost {{ background:{PANEL2};color:{TEXT};border:1px solid {BORDER};
            border-radius:8px;padding:8px 12px;font-weight:600; }}
        QPushButton#ghost:hover {{ border-color:{ACCENT};color:{ACCENT}; }}
        QLineEdit {{ background:{PANEL2};border:1px solid {BORDER};border-radius:8px;padding:9px 10px;color:{TEXT}; }}
        QLineEdit:focus {{ border-color:{ACCENT}; }}
        QTableWidget {{ background:{PANEL};border:none;gridline-color:{BORDER};selection-background-color:{PANEL2}; }}
        QTableWidget::item {{ padding:7px 6px;border-bottom:1px solid #20242c; }}
        QTableWidget::item:selected {{ background:#231a12;color:{TEXT}; }}
        QHeaderView::section {{ background:{PANEL};color:{MUTED};border:none;border-bottom:1px solid {BORDER};
            padding:8px 6px;font-weight:700;font-size:12px; }}
        QTextEdit#evidence {{ background:{PANEL2};border:1px solid {BORDER};border-radius:8px;color:#d7deea;
            font-family:'Cascadia Code','Consolas',monospace;font-size:12px;padding:8px; }}
        QScrollBar:vertical {{ background:transparent;width:9px; }}
        QScrollBar::handle:vertical {{ background:{BORDER};border-radius:4px; }}
        """


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("NullForge")
    NullForge().show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
