# Sonuç Raporu — NullForge Tespit Sonuçları

> Bu rapor, tespit aracının **gerçekçi hacimdeki** veri setleri üzerinde ölçülen
> sonuçlarını özetler. Veri setleri çoğunlukla iyi huylu arka plan trafiği
> içine gömülü gerçek saldırı kampanyalarından oluşur (bkz. `lab/generate_datasets.py`,
> tohum=1337, tekrarlanabilir). Amaç, aracın gerçek bir SOC'ta olduğu gibi
> **gürültüden saldırıyı ayırabildiğini** göstermektir.

## 1. Genel özet

| Olay | Girdi hacmi | Üretilen bulgu | Temiz veride bulgu (yanlış pozitif) |
|------|-------------|----------------|--------------------------------------|
| Log4Shell | 319 istek + bağlantı logu | **112** | **0** |
| Equifax | 159 istek + süreç logu | **29** | **0** |
| Mirai | 170 telnet olayı | **139** | **0** |
| Colonial Pipeline | 91 kimlik doğrulama olayı | **14** | **0** |
| Heartbleed | pcap (çok akışlı) | **32** | **0** |
| **TOPLAM** | | **326** | **0** |

> **Kritik sonuç:** Beş olayın tamamında, yüzlerce iyi huylu kaydın arasına
> gömülü saldırılar yakalandı ve **temiz veride tek bir yanlış pozitif
> üretilmedi**. Bu, kuralların hassas (precise) olduğunu gösterir.

## 2. Olay bazında kural dağılımı ve önem dereceleri

### Log4Shell (112 bulgu)
| Kural | Adet | Tür |
|-------|------|-----|
| jndi_obfuscation | 73 | imza (gizleme çözen) |
| jndi_signature | 26 | imza |
| outbound_ldap_rmi | 7 | davranış (callback) |
| jndi_burst | 6 | eşik |
Önem: 7 critical, 99 high, 6 medium.

### Equifax (29 bulgu)
| Kural | Adet | Tür |
|-------|------|-----|
| ognl_signature | 19 | imza |
| web_process_exec | 8 | davranış |
| ognl_scan | 2 | eşik |
Önem: 26 critical, 1 high, 2 medium.

### Mirai (139 bulgu)
| Kural | Adet | Tür |
|-------|------|-----|
| default_creds | 124 | imza |
| telnet_bruteforce | 9 | eşik |
| post_login_download | 6 | davranış |
Önem: 9 critical, 130 high.

### Colonial Pipeline (14 bulgu)
| Kural | Adet | Tür |
|-------|------|-----|
| offhours_or_foreign | 6 | davranış |
| dormant_account_active | 6 | davranış |
| failed_then_success | 2 | davranış/eşik |
Önem: 8 high, 6 medium.

### Heartbleed (32 bulgu)
| Kural | Adet | Tür |
|-------|------|-----|
| oversized_heartbeat | 26 | anomali/imza |
| heartbeat_flood | 4 | eşik |
| pre_handshake_heartbeat | 2 | davranış |
Önem: 26 critical, 2 high, 4 medium.

## 3. Yakalama anı (tespit süresi)

Her olayda saldırı **ilk kötü niyetli kayıtta** yakalanır:
- **Log4Shell / Equifax:** ilk sömürü isteğinde (callback/komut çalışmadan önce).
- **Mirai:** ilk varsayılan-parola denemesinde ve brute force eşiği aşılır aşılmaz.
- **Colonial:** atıl hesabın ilk gece/ofis-dışı girişinde.
- **Heartbleed:** bildirilen uzunluğun gerçek yükü aştığı ilk heartbeat'te.

## 4. Doğrulama

- **Otomatik testler:** `python -m pytest -q` → **18/18 geçer**
  (her olayda saldırılı veri kuralları tetikler, temiz veri 0 alarm).
- **Canlı lab (Log4Shell):** Docker lab'da gerçek sömürü yapıldı; zafiyetli
  uygulama gerçekten dışarı LDAP callback denedi, `fake-ldap` kaydetti ve araç
  gerçek `conn.log` üzerinde CRITICAL alarm üretti (bkz. `docs/03`).

## 5. Yanlış pozitif / negatif değerlendirmesi

- **Yanlış pozitif:** 5 olayın temiz veri setlerinde **0**. İyi huylu trafikte
  `${total}` gibi şablon ifadeleri, normal telnet/VPN girişleri, normal TLS
  heartbeat'leri bilinçli tuzak olarak konuldu; hiçbiri alarm üretmedi.
- **Yanlış negatif (bilinen):** Standart dışı callback portu, eşik altı çok
  yavaş tarama, base64 ile gizlenmiş Log4Shell yükü gibi kenar durumlar
  `docs/04-atlatma-oz-degerlendirme.md`'de analiz edildi ve v2 yama fikirleri
  verildi (katmanlı savunma bu durumların çoğunu yine yakalar).

## 6. Sonuçları yeniden üretmek

```powershell
python lab/generate_datasets.py        # veri setlerini yeniden üret (seed=1337)
python lab/make_heartbleed_pcap.py     # heartbleed pcap'lerini üret
python -m pytest -q                    # 18/18
# tek tek:
python detector.py --input sample_data/attack_access.log --conn sample_data/attack_conn.log --pretty
python equifax_detector.py --input sample_data/equifax_requests.log --proc sample_data/equifax_proc.log --pretty
python mirai_detector.py --input sample_data/mirai_telnet.log --pretty
python colonial_detector.py --input sample_data/colonial_auth.log --pretty
python heartbleed_detector.py --input sample_data/heartbleed_attack.pcap --pretty
```
