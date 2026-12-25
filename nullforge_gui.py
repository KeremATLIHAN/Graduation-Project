#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nullforge_gui.py — NullForge · Log4Shell Tespit Paneli (PySide6)
================================================================
Bu arayuz, detector.py icindeki SAVUNMA amacli tespit motorunu gorsel bir
panele baglar. Hicbir saldiri yapmaz; yalnizca log dosyalarini okuyup
detector.run_detection() ile alarm uretir ve NullForge temasinda gosterir.

Calistirma:
    pip install PySide6
    python nullforge_gui.py

Tasarim: koyu zemin + turuncu/lava vurgu (NullForge kurumsal kimligi).
"""

from __future__ import annotations

import json
import os
import sys

from PySide6.QtCore import Qt, QSize
from PySide6.QtGui import QColor, QFont, QPainter, QBrush, QPixmap, QLinearGradient
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QLabel, QPushButton, QFrame,
    QHBoxLayout, QVBoxLayout, QGridLayout, QFileDialog, QTableWidget,
    QTableWidgetItem, QHeaderView, QTextEdit, QLineEdit, QSizePolicy,
    QAbstractItemView, QMessageBox,
)

# Ayni klasordeki tespit motorunu import et
ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
import detector  # noqa: E402


# ---------------------------------------------------------------------------
# Renk paleti (mockup'tan)
# ---------------------------------------------------------------------------
BG        = "#0c0e12"   # ana zemin
PANEL     = "#15181e"   # kart zemini
PANEL2    = "#1b1f27"   # ikincil kart
BORDER    = "#262b34"
TEXT      = "#e7eaf0"
MUTED     = "#8a93a3"
ACCENT    = "#ff6a1a"   # NullForge turuncu
ACCENT2   = "#ff9142"

SEV_STYLE = {
    "critical": ("#3a1416", "#ff5c62"),
    "high":     ("#3a2410", "#ff9f45"),
    "medium":   ("#37330f", "#ffd84d"),
    "low":      ("#102838", "#5cb3ff"),
}
RULE_LABEL = {
    "jndi_signature":   "JNDI İmza",
    "jndi_obfuscation": "JNDI Gizleme",
    "jndi_burst":       "JNDI Tarama (eşik)",
    "outbound_ldap_rmi":"Giden LDAP/RMI",
}


# ---------------------------------------------------------------------------
# NullForge logosu (NF monogram) — basit painted pixmap
# ---------------------------------------------------------------------------
def make_logo(size: int = 44) -> QPixmap:
    pm = QPixmap(size, size)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    grad = QLinearGradient(0, 0, size, size)
    grad.setColorAt(0, QColor(ACCENT))
    grad.setColorAt(1, QColor("#ff4d00"))
    p.setBrush(QBrush(grad))
    p.setPen(Qt.NoPen)
    p.drawRoundedRect(0, 0, size, size, 10, 10)
    p.setPen(QColor("#0c0e12"))
    f = QFont("Segoe UI", int(size * 0.42), QFont.Black)
    p.setFont(f)
    p.drawText(pm.rect(), Qt.AlignCenter, "NF")
    p.end()
    return pm


# ---------------------------------------------------------------------------
# Yardimci kucuk bilesenler
# ---------------------------------------------------------------------------
class StatTile(QFrame):
    """Ustteki sayac kutucugu (Toplam, Critical, High...)."""
    def __init__(self, title: str, accent: str = MUTED):
        super().__init__()
        self.setObjectName("tile")
        self.setMinimumHeight(78)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 12, 16, 12)
        self.title = QLabel(title)
        self.title.setStyleSheet(f"color:{MUTED}; font-size:12px; font-weight:600;")
        self.value = QLabel("0")
        self.value.setStyleSheet(
            f"color:{accent}; font-size:26px; font-weight:800;")
        lay.addWidget(self.title)
        lay.addWidget(self.value)

    def set_value(self, v):
        self.value.setText(str(v))


def sev_badge(text: str) -> QLabel:
    bg, fg = SEV_STYLE.get(text, (PANEL2, MUTED))
    lbl = QLabel(text.upper())
    lbl.setAlignment(Qt.AlignCenter)
    lbl.setStyleSheet(
        f"background:{bg}; color:{fg}; border-radius:6px; padding:3px 8px;"
        f"font-size:11px; font-weight:700;")
    return lbl


# ---------------------------------------------------------------------------
# Ana pencere
# ---------------------------------------------------------------------------
class NullForge(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("NullForge — Log4Shell Tespit Paneli")
        self.resize(1240, 760)
        self.alarms: list[dict] = []

        central = QWidget()
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        root.addWidget(self._sidebar())
        root.addWidget(self._main_area(), 1)

        self.setStyleSheet(self._qss())
        self._update_stats()

    # ---- Sol menu --------------------------------------------------------
    def _sidebar(self) -> QWidget:
        bar = QFrame()
        bar.setObjectName("sidebar")
        bar.setFixedWidth(210)
        lay = QVBoxLayout(bar)
        lay.setContentsMargins(18, 20, 18, 20)
        lay.setSpacing(6)

        logo_row = QHBoxLayout()
        logo = QLabel()
        logo.setPixmap(make_logo(40))
        name = QLabel("NULLFORGE")
        name.setStyleSheet("color:#fff; font-size:16px; font-weight:800; letter-spacing:1px;")
        logo_row.addWidget(logo)
        logo_row.addWidget(name)
        logo_row.addStretch()
        lay.addLayout(logo_row)
        lay.addSpacing(18)

        for i, (icon, text) in enumerate([
            ("▣", "Dashboard"), ("◎", "Loglar"), ("⚡", "Kurallar"),
            ("◈", "Lab"), ("⬡", "Rapor"),
        ]):
            b = QPushButton(f"  {icon}   {text}")
            b.setObjectName("navActive" if i == 0 else "nav")
            b.setCursor(Qt.PointingHandCursor)
            b.setCheckable(True)
            if i == 0:
                b.setChecked(True)
            lay.addWidget(b)

        lay.addStretch()
        foot = QLabel("CVE-2021-44228\nATT&CK T1190")
        foot.setStyleSheet(f"color:{MUTED}; font-size:11px;")
        lay.addWidget(foot)
        return bar

    # ---- Ana alan --------------------------------------------------------
    def _main_area(self) -> QWidget:
        w = QFrame()
        w.setObjectName("content")
        outer = QVBoxLayout(w)
        outer.setContentsMargins(22, 20, 22, 20)
        outer.setSpacing(16)

        # Baslik
        head = QVBoxLayout()
        title = QLabel("NULLFORGE")
        title.setStyleSheet("color:#fff; font-size:30px; font-weight:900; letter-spacing:4px;")
        title.setAlignment(Qt.AlignCenter)
        tag = QLabel("Break assumptions. Forge resilience.  ·  Log4Shell Tespit Motoru")
        tag.setStyleSheet(f"color:{MUTED}; font-size:13px;")
        tag.setAlignment(Qt.AlignCenter)
        head.addWidget(title)
        head.addWidget(tag)
        outer.addLayout(head)

        # Girdi karti
        outer.addWidget(self._input_card())

        # Stat kutulari
        outer.addLayout(self._stats_row())

        # Alt: tablo + detay
        body = QHBoxLayout()
        body.setSpacing(16)
        body.addWidget(self._findings_card(), 3)
        body.addWidget(self._details_card(), 2)
        outer.addLayout(body, 1)
        return w

    def _input_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        lay = QGridLayout(card)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setHorizontalSpacing(12)

        head = QLabel("◉  Veri Kaynağı  (HTTP erişim logu / giden bağlantı logu)")
        head.setStyleSheet(f"color:{TEXT}; font-size:14px; font-weight:700;")
        lay.addWidget(head, 0, 0, 1, 4)

        self.access_edit = QLineEdit()
        self.access_edit.setPlaceholderText("access.log — HTTP erişim logu")
        self.conn_edit = QLineEdit()
        self.conn_edit.setPlaceholderText("conn.log — giden bağlantı logu (opsiyonel)")

        acc_btn = QPushButton("Seç…")
        acc_btn.setObjectName("ghost")
        acc_btn.clicked.connect(lambda: self._pick(self.access_edit))
        con_btn = QPushButton("Seç…")
        con_btn.setObjectName("ghost")
        con_btn.clicked.connect(lambda: self._pick(self.conn_edit))

        lay.addWidget(self.access_edit, 1, 0, 1, 2)
        lay.addWidget(acc_btn, 1, 2)
        lay.addWidget(self.conn_edit, 2, 0, 1, 2)
        lay.addWidget(con_btn, 2, 2)

        sample = QPushButton("Örnek saldırı verisini yükle")
        sample.setObjectName("ghost")
        sample.clicked.connect(self._load_sample)
        lay.addWidget(sample, 1, 3)

        self.run_btn = QPushButton("▶  Taramayı Başlat")
        self.run_btn.setObjectName("primary")
        self.run_btn.setCursor(Qt.PointingHandCursor)
        self.run_btn.clicked.connect(self._run)
        lay.addWidget(self.run_btn, 2, 3)

        export = QPushButton("JSON dışa aktar")
        export.setObjectName("ghost")
        export.clicked.connect(self._export)
        lay.addWidget(export, 0, 3)
        return card

    def _stats_row(self) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(12)
        self.t_total = StatTile("Toplam Alarm", ACCENT)
        self.t_crit = StatTile("Critical", SEV_STYLE["critical"][1])
        self.t_high = StatTile("High", SEV_STYLE["high"][1])
        self.t_med = StatTile("Medium", SEV_STYLE["medium"][1])
        self.t_low = StatTile("Low", SEV_STYLE["low"][1])
        self.t_rules = StatTile("Tetiklenen Kural", TEXT)
        for t in (self.t_total, self.t_crit, self.t_high,
                  self.t_med, self.t_low, self.t_rules):
            row.addWidget(t)
        return row

    def _findings_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 14, 16, 14)
        self.find_head = QLabel("🐞  Bulgular (0)")
        self.find_head.setStyleSheet(f"color:{TEXT}; font-size:15px; font-weight:700;")
        lay.addWidget(self.find_head)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["#", "Zaman", "Kural", "Önem", "Kaynak"])
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setShowGrid(False)
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.Stretch)
        self.table.itemSelectionChanged.connect(self._show_detail)
        lay.addWidget(self.table)
        return card

    def _details_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(16, 14, 16, 14)
        head = QLabel("📄  Kanıt / Detay")
        head.setStyleSheet(f"color:{TEXT}; font-size:15px; font-weight:700;")
        lay.addWidget(head)

        self.d_badge = sev_badge("low")
        self.d_badge.setVisible(False)
        self.d_rule = QLabel("—")
        self.d_rule.setStyleSheet(f"color:#fff; font-size:16px; font-weight:800;")
        brow = QHBoxLayout()
        brow.addWidget(self.d_badge)
        brow.addWidget(self.d_rule)
        brow.addStretch()
        lay.addLayout(brow)

        self.d_meta = QLabel("Bir bulgu seçin.")
        self.d_meta.setStyleSheet(f"color:{MUTED}; font-size:12px;")
        self.d_meta.setWordWrap(True)
        lay.addWidget(self.d_meta)

        ev = QLabel("Kanıt (ham kayıt)")
        ev.setStyleSheet(f"color:{MUTED}; font-size:12px; font-weight:700; margin-top:6px;")
        lay.addWidget(ev)
        self.d_evidence = QTextEdit()
        self.d_evidence.setReadOnly(True)
        self.d_evidence.setObjectName("evidence")
        lay.addWidget(self.d_evidence, 1)
        return card

    # ---- Islevler --------------------------------------------------------
    def _pick(self, edit: QLineEdit):
        path, _ = QFileDialog.getOpenFileName(
            self, "Log dosyası seç", ROOT, "Log/Metin (*.log *.txt);;Tümü (*.*)")
        if path:
            edit.setText(path)

    def _load_sample(self):
        self.access_edit.setText(os.path.join(ROOT, "sample_data", "attack_access.log"))
        self.conn_edit.setText(os.path.join(ROOT, "sample_data", "attack_conn.log"))

    def _run(self):
        access = self.access_edit.text().strip() or None
        conn = self.conn_edit.text().strip() or None
        if not access and not conn:
            QMessageBox.warning(self, "Eksik girdi",
                                "En az bir log dosyası seçin veya örnek veriyi yükleyin.")
            return
        try:
            self.alarms = detector.run_detection(access, conn)
        except Exception as e:  # dosya yok / okunamadi
            QMessageBox.critical(self, "Hata", f"Tarama başarısız:\n{e}")
            return
        self._fill_table()
        self._update_stats()

    def _fill_table(self):
        self.table.setRowCount(0)
        for i, a in enumerate(self.alarms, 1):
            r = self.table.rowCount()
            self.table.insertRow(r)
            self.table.setItem(r, 0, QTableWidgetItem(str(i)))
            self.table.setItem(r, 1, QTableWidgetItem(a["timestamp"]))
            self.table.setItem(r, 2, QTableWidgetItem(
                RULE_LABEL.get(a["rule_name"], a["rule_name"])))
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
        self.d_badge.setVisible(True)
        self.d_badge.setText(a["severity"].upper())
        self.d_badge.setStyleSheet(
            f"background:{bg}; color:{fg}; border-radius:6px; padding:3px 8px;"
            f"font-size:11px; font-weight:700;")
        self.d_rule.setText(RULE_LABEL.get(a["rule_name"], a["rule_name"]))
        self.d_meta.setText(
            f"<b>Zaman:</b> {a['timestamp']}<br>"
            f"<b>Kaynak:</b> {a['source']}<br>"
            f"<b>ATT&CK:</b> {a['attack_technique']}<br>"
            f"<b>Kural adı:</b> {a['rule_name']}")
        self.d_evidence.setPlainText(a["evidence"])

    def _update_stats(self):
        from collections import Counter
        c = Counter(a["severity"] for a in self.alarms)
        self.t_total.set_value(len(self.alarms))
        self.t_crit.set_value(c.get("critical", 0))
        self.t_high.set_value(c.get("high", 0))
        self.t_med.set_value(c.get("medium", 0))
        self.t_low.set_value(c.get("low", 0))
        self.t_rules.set_value(len({a["rule_name"] for a in self.alarms}))

    def _export(self):
        if not self.alarms:
            QMessageBox.information(self, "Boş", "Önce bir tarama çalıştırın.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Alarmları kaydet", os.path.join(ROOT, "alarms.json"),
            "JSON (*.json)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.alarms, f, ensure_ascii=False, indent=2)
            QMessageBox.information(self, "Kaydedildi", f"{len(self.alarms)} alarm yazıldı:\n{path}")

    # ---- Tema (QSS) ------------------------------------------------------
    def _qss(self) -> str:
        return f"""
        QWidget {{ background:{BG}; color:{TEXT};
                   font-family:'Segoe UI','Inter',sans-serif; font-size:13px; }}
        #sidebar {{ background:#0a0c10; border-right:1px solid {BORDER}; }}
        #content {{ background:{BG}; }}
        #card, #tile {{ background:{PANEL}; border:1px solid {BORDER};
                        border-radius:12px; }}
        QPushButton#nav, QPushButton#navActive {{
            text-align:left; padding:10px 12px; border:none; border-radius:8px;
            color:{MUTED}; font-size:13px; font-weight:600; }}
        QPushButton#nav:hover {{ background:{PANEL2}; color:{TEXT}; }}
        QPushButton#navActive {{ background:{PANEL2}; color:{ACCENT}; }}
        QPushButton#primary {{
            background:{ACCENT}; color:#0c0e12; border:none; border-radius:9px;
            padding:10px 18px; font-size:14px; font-weight:800; }}
        QPushButton#primary:hover {{ background:{ACCENT2}; }}
        QPushButton#ghost {{
            background:{PANEL2}; color:{TEXT}; border:1px solid {BORDER};
            border-radius:8px; padding:8px 12px; font-weight:600; }}
        QPushButton#ghost:hover {{ border-color:{ACCENT}; color:{ACCENT}; }}
        QLineEdit {{ background:{PANEL2}; border:1px solid {BORDER};
                     border-radius:8px; padding:9px 10px; color:{TEXT}; }}
        QLineEdit:focus {{ border-color:{ACCENT}; }}
        QTableWidget {{ background:{PANEL}; border:none; gridline-color:{BORDER};
                        selection-background-color:{PANEL2}; }}
        QTableWidget::item {{ padding:7px 6px; border-bottom:1px solid #20242c; }}
        QTableWidget::item:selected {{ background:#231a12; color:{TEXT}; }}
        QHeaderView::section {{ background:{PANEL}; color:{MUTED}; border:none;
            border-bottom:1px solid {BORDER}; padding:8px 6px;
            font-weight:700; font-size:12px; }}
        QTextEdit#evidence {{ background:{PANEL2}; border:1px solid {BORDER};
            border-radius:8px; color:#d7deea; font-family:'Cascadia Code','Consolas',monospace;
            font-size:12px; padding:8px; }}
        QScrollBar:vertical {{ background:transparent; width:9px; }}
        QScrollBar::handle:vertical {{ background:{BORDER}; border-radius:4px; }}
        """


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("NullForge")
    win = NullForge()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
