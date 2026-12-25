# Ek C · Sunum — NullForge (10 dakika + sorular)

> Sunulabilir PowerPoint hazır: **`docs/NullForge-Sunum.pptx`** (12 slayt, koyu/turuncu
> NullForge teması). Bu dosya aşağıdaki akışın birebir karşılığıdır; slaytları buradan
> düzenleyebilir veya genişletebilirsin. Aşağısı konuşma notu / akış özetidir.

## Slayt akışı (12 slayt)

| # | Slayt | Mesaj |
|---|-------|-------|
| 1 | **Kapak** | NullForge — 5 gerçek siber olay için tespit motoru |
| 2 | **Özet** | 5 olay · 16 kural · 326 bulgu · 0 yanlış pozitif · 18/18 test · 1 canlı lab |
| 3 | **Kapsam** | Log4Shell (2021) · Equifax (2017) · Mirai (2016) · Colonial (2021) · Heartbleed (2014) |
| 4 | **Mimari** | Log/pcap → kurallar → JSON alarm (6 alan) → NullForge paneli · hepsi saf Python |
| 5 | **Yöntem** | Üç kural türü: imza + davranış + eşik (olay başına ≥3, en az 1 imza + 1 davranış) |
| 6 | **Referans olay** | Log4Shell anatomisi + ATT&CK (T1190→T1059→T1105), "girişte payload / çıkışta callback" |
| 7 | **Sonuçlar** | Olay başına bulgu grafiği + 326 toplam / 0 yanlış pozitif |
| 8 | **Demo** | Canlı akış + gerçek lab kanıtı (9 CRITICAL callback alarmı) |
| 9 | **Atlatma günü** | 2 zayıf nokta (standart dışı port, yavaş tarama) + v2 yaması |
| 10 | **Savunma** | "Ben orada olsaydım" + 3 kalıcı öneri (güncelle / gideni kıs / sürekli izle) |
| 11 | **Doğrulama** | 18/18 test · seed=1337 tekrarlanabilir veri · canlı Docker |
| 12 | **Kapanış** | Özet + GitHub linki + sorular |

## Zaman planı (~10 dk)

- **1 dk** — Olayın hikâyesi (slayt 1–3): "Aralık 2021, tek metin satırı milyonlarca sunucuda RCE."
- **2 dk** — Saldırı anatomisi + ATT&CK (slayt 4–6).
- **4 dk — CANLI DEMO (en kritik, slayt 7–8):**
  1. `docker compose up -d` → lab ayakta (veya hazır ekran).
  2. `.\lab\attack_replay.ps1` → saldırıyı izole hedefte çalıştır.
  3. **NullForge panelini aç** (`python nullforge_gui.py`), örnek/lab verisini yükle,
     **Taramayı Başlat** → sayaçlar dolar, tabloda kurallar, sağda kanıt + önerilen aksiyon.
  4. Temiz veriyi yükle → **0 alarm** göster (yanlış pozitif yok).
  > Yedek: Docker sorun çıkarırsa `--pretty` komut çıktısı ve
  > `python -m pytest -q` (18/18) ekranı demo olarak yeterli.
- **2 dk** — Atlatma günü (slayt 9).
- **1 dk** — "Ben orada olsaydım" + öneriler (slayt 10).
- **+5 dk** — Eğitmen soruları → `docs/hoca-sorulari.md`.

## Çoklu olay turu (demo içinde, hızlı)

Panelde sol bardan her olayı seçip örnek veriyi yükleyerek 10–15 saniyede göster:
Log4Shell **112**, Equifax **29**, Mirai **139**, Colonial **14**, Heartbleed **32** bulgu;
her olayın temiz verisinde **0**.

---

### Demo öncesi kontrol listesi
- [ ] Docker Desktop açık, imajlar hazır (`docker compose up -d` bir kez denendi).
- [ ] `python nullforge_gui.py` bir kez test edildi.
- [ ] `python -m pytest -q` → 18/18 PASS.
- [ ] `docs/NullForge-Sunum.pptx` açılıyor, yedek ekran görüntüleri hazır.
- [ ] GitHub deposu güncel ve link sunumda (kapanış slaytında).
