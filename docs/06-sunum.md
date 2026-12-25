# Ek C · Sunum Akışı — NullForge (10 dakika + sorular)

> Sunum dosyasını (PowerPoint/slayt) bu iskeletten üret. Her satır ~1 slayt.

## 1 dk — Olayın hikâyesi
- "Aralık 2021: tek bir metin satırı, milyonlarca sunucuda uzaktan kod çalıştırdı."
- Log4Shell nedir, kimi etkiledi (CVSS 10.0, internet ölçeğinde tarama).

## 2 dk — Saldırının anatomisi + ATT&CK
- Akış: `${jndi:ldap://...}` → JNDI lookup → giden LDAP → uzak sınıf → RCE.
- ATT&CK: T1190 (Initial Access) → T1059 (Execution) → T1105 (C2).
- "Saldırgan 2 yerde iz bırakır: **girişte** payload, **çıkışta** callback."

## 4 dk — CANLI DEMO (en kritik bölüm)
1. `docker compose up -d` → lab ayakta (veya hazır ekran).
2. `.\lab\attack_replay.ps1` → saldırıyı izole hedefte çalıştır.
3. **NullForge panelini aç** (`python nullforge_gui.py`), örnek/lab verisini yükle,
   **Taramayı Başlat** → sayaçlar dolar, tabloda 4 kural, sağda kanıt paneli.
4. Temiz veriyi yükle → **0 alarm** göster (yanlış pozitif yok).
> Yedek: İnternet/Docker sorun çıkarırsa `--pretty` komut çıktısı ve
> `python tests\test_detector.py` (9/9) ekranı demo olarak yeterli.

## 2 dk — Atlatma günü
- Hangi 2 noktada atlatıldım (standart dışı port, yavaş tarama) ve **neden**.
- v2 yaması: davranışsal beyaz liste + burst'ü zenginleştirici yapma.
- Mesaj: "Atlatılmak değil, atlatmayı analiz edip kapatmak önemli."

## 1 dk — "Ben orada olsaydım…"
- "Saldırıyı 1. adımda, callback olmadan durdururdum."
- Kuruma 3 kalıcı öneri (güncelle / giden bağlantıyı kıs / sürekli izle).

## +5 dk — Eğitmen soruları
- Kodun herhangi bir bölümü sorulabilir → `docs/hoca-sorulari.md`'yi çalış.

---

### Demo öncesi kontrol listesi
- [ ] Docker Desktop açık, imajlar çekilmiş (`docker compose pull`).
- [ ] `python nullforge_gui.py` bir kez test edildi.
- [ ] `python tests\test_detector.py` → 9/9 PASS.
- [ ] Yedek ekran görüntüleri hazır (internet kesilirse).
- [ ] GitHub deposu güncel ve link sunumda.
