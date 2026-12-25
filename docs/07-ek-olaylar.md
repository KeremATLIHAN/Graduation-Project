# Ek Olaylar — Equifax · Mirai · Colonial Pipeline

> Log4Shell ana olaydır (ayrıntılı analiz: `docs/01-EkA-olay-analizi.md`).
> Bu doküman eklenen 3 olayın kısa analizini, kurallarını ve çalıştırma
> komutlarını içerir. Hepsi aynı NullForge çekirdeğini (`nfcore.py`) kullanır
> ve aynı 6 alanlı JSON alarm formatını üretir.

---

## 1. Equifax — Apache Struts 2 OGNL (CVE-2017-5638)

**Ne oldu?** Struts 2 Jakarta Multipart ayrıştırıcısı, `Content-Type`
başlığındaki OGNL ifadesini çalıştırıyordu. Yaması çıkmış ama uygulanmamıştı;
saldırganlar aylarca kaldı, ~147 milyon kişinin verisi sızdı.

**ATT&CK:** T1190 (Exploit Public-Facing Application) → T1059 (Command Exec).

**Veri kaynakları:** istek logu (`Content-Type` dahil) + süreç logu.

| Kural | Tür | ATT&CK | Yakalar |
|-------|-----|--------|---------|
| `ognl_signature` | İmza | T1190 | Content-Type'ta `%{...}` / `(#...)` OGNL ifadesi |
| `ognl_scan` | Eşik | T1190 | Tek IP'den kısa sürede çok OGNL isteği |
| `web_process_exec` | Davranış | T1059 | java/tomcat sürecinden shell/komut (whoami, /etc/passwd…) |

**Çalıştır:** `python equifax_detector.py --input sample_data/equifax_requests.log --proc sample_data/equifax_proc.log --pretty`
**Sonuç:** saldırılı → 29 alarm (3 kural), temiz → 0.

**"O gün orada olsaydım":** OGNL imzasını ilk istekte yakalar, yaması uygulanmamış
olsa bile sömürüyü komut çalışmadan görürdüm. Kalıcı önlem: Struts güncelleme +
web sürecinin komut başlatmasını kısıtlama.

---

## 2. Mirai — IoT telnet botnet (2016)

**Ne oldu?** Varsayılan parolası değişmemiş kamera/modemler telnet brute force
ile ele geçirildi, dev bir DDoS botnet'i kuruldu. (Gerçek Mirai kodu
KULLANILMADI; yalnızca auth logu izleri tespit edilir.)

**ATT&CK:** T1110 (Brute Force), T1078.001 (Default Accounts), T1105 (indirme).

**Veri kaynağı:** telnet kimlik doğrulama logu.

| Kural | Tür | ATT&CK | Yakalar |
|-------|-----|--------|---------|
| `default_creds` | İmza | T1078.001 | Bilinen varsayılan kullanıcı/parola (root/xc3511…) |
| `telnet_bruteforce` | Eşik | T1110 | Tek IP'den kısa sürede çok başarısız giriş |
| `post_login_download` | Davranış | T1105 | Başarılı giriş sonrası `wget/busybox/.sh` indirme |

**Çalıştır:** `python mirai_detector.py --input sample_data/mirai_telnet.log --pretty`
**Sonuç:** saldırılı → 139 alarm (3 kural), temiz → 0.

**"O gün orada olsaydım":** Brute force eşiğinde ve ilk varsayılan-parola
denemesinde yakalar, cihaz ele geçmeden alarm üretirdim. Kalıcı önlem: varsayılan
parolaları zorunlu değiştirme + telnet'i kapatma.

---

## 3. Colonial Pipeline — VPN Valid Accounts (Mayıs 2021)

**Ne oldu?** MFA'sız, eski/atıl bir VPN hesabının parolasıyla giriş yapıldı;
ABD doğu kıyısında yakıt dağıtımı günlerce aksadı. (Fidye aşaması senaryodur.)

**ATT&CK:** T1133 (External Remote Services), T1078 (Valid Accounts).

**Veri kaynağı:** VPN/SSH kimlik doğrulama logu.

| Kural | Tür | ATT&CK | Yakalar |
|-------|-----|--------|---------|
| `failed_then_success` | Davranış/eşik | T1110 | Ardışık başarısız sonra başarılı giriş |
| `offhours_or_foreign` | Davranış | T1078 | Gece saati veya ofis dışı IP'den başarılı giriş |
| `dormant_account_active` | Davranış | T1078 | Uzun süredir atıl hesabın aniden aktifleşmesi |

**Çalıştır:** `python colonial_detector.py --input sample_data/colonial_auth.log --pretty`
**Sonuç:** saldırılı → 14 alarm (3 kural), temiz → 0.

**"O gün orada olsaydım":** Atıl hesabın gece + ofis dışı IP'den, başarısız
denemeler ardından girişini anında şüpheli işaretlerdim. Kalıcı önlem: MFA
zorunluluğu + atıl hesapları kapatma + coğrafi/saat tabanlı erişim kuralları.

---

---

## 4. Heartbleed — OpenSSL TLS Heartbeat (CVE-2014-0160)

**Ne oldu?** OpenSSL'in TLS heartbeat uzantısındaki sınır denetimi hatası:
heartbeat isteğinde **bildirilen yük uzunluğu**, pakette **gerçekten gönderilen
yükten** büyük olabiliyordu. Zafiyetli sunucu farkı kendi belleğinden okuyup
geri yolluyordu (oturum çerezleri, özel anahtar parça parça sızabiliyordu).

**ATT&CK:** T1190 (Exploit Public-Facing Application).

**Veri kaynağı:** `.pcap` (ağ yakalaması). Bu olay kartın "zor" olanıdır çünkü
log değil **paket** analizi gerektirir. Detektör, ek kütüphane olmadan **saf
Python** ile pcap'i çözer: Ethernet → IPv4 → TCP → TLS kayıt → Heartbeat mesajı.

| Kural | Tür | ATT&CK | Yakalar |
|-------|-----|--------|---------|
| `oversized_heartbeat` | Anomali/imza | T1190 | bildirilen_uzunluk > pakette gerçek yük (sızıntı) |
| `heartbeat_flood` | Eşik | T1190 | tek akıştan kısa sürede çok heartbeat (el sıkışma sonrası) |
| `pre_handshake_heartbeat` | Davranış | T1190 | el sıkışma tamamlanmadan gelen heartbeat |

**Örnek pcap üret:** `python lab/make_heartbleed_pcap.py`
**Çalıştır:** `python heartbleed_detector.py --input sample_data/heartbleed_attack.pcap --pretty`
**Sonuç:** saldırılı → 32 alarm (3 kural), temiz → 0.

**"O gün orada olsaydım":** Bildirilen uzunluğun gerçek yükü aştığı ilk
heartbeat'te alarm verir, sunucu belleği sızmadan keserdim. Kalıcı önlem:
OpenSSL güncelleme (yamalı sürüm) + sızmış olabilecek anahtar/çerezleri
yenileme (anahtar rotasyonu).

---

> **Not (imza/davranış dengesi):** Equifax ve Heartbleed imza/anomali ağırlıklıdır
> (OGNL deseni ve "bildirilen > gerçek" nettir); Mirai ve Colonial davranış/eşik
> ağırlıklıdır çünkü "geçerli kimlikle giriş" tek bir satırda kötü görünmez —
> ancak bağlam (hız, saat, hesap geçmişi) içinde kötüdür. Bu, neden tek tip
> kuralın yetmediğinin güzel bir örneğidir.
