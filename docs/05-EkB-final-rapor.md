# Ek B · Final Raporu — NullForge / Log4Shell

> Gün 7 teslimi. 6–10 sayfa önerilir. Aşağıdaki iskeleti doldur; **[...]**
> alanları ekran görüntüsü ve kendi gözlemlerinle tamamlanacak.

---

## Yönetici Özeti (yarım sayfa, teknik olmayan)

Aralık 2021'de ortaya çıkan **Log4Shell** açığı (CVE-2021-44228), çok yaygın
kullanılan bir Java günlükleme kütüphanesindeki bir kusurdu. Saldırganın, bir
web sitesine gönderdiği **tek bir özel metinle** sunucuda uzaktan komut
çalıştırmasına izin veriyordu — şifre veya yetki gerekmeden. Dünya genelinde
milyonlarca sistem etkilendi.

Bu projede, ticari hiçbir güvenlik ürünü kullanmadan, bu saldırıyı izole bir
laboratuvarda güvenle yeniden ürettim ve saldırıyı **ilk saniyesinde** yakalayan
kendi tespit aracım **NullForge**'u geliştirdim. Araç, saldırı girişimini
sunucuya zarar vermeden, henüz kod çalışmadan tespit ediyor. Kuruma önerim:
Log4j'yi güncellemek + giden bağlantıları kısıtlamak + bu tür bir log izleme
katmanını kalıcı hale getirmek.

---

## 1. Olay Analizi
*(docs/01-EkA-olay-analizi.md içeriğinin gözden geçirilmiş hâli — buraya taşı.)*

## 2. Laboratuvar Ortamı
- **Mimari:** `vulnerable-app` (ghcr.io/christophetd/log4shell-vulnerable-app)
  + `fake-ldap` (pasif gözlemci), ikisi de internete kapalı `labnet` ağında.
- **İzolasyon:** `networks.labnet.internal: true` → konteynerler internete çıkamaz.
- **Saldırının yeniden üretimi:** `lab/attack_replay.ps1` yalnızca 127.0.0.1:8080
  hedefine `X-Api-Version` başlığında Log4Shell IoC'si gönderir.
- **Kanıt:** `docker logs lab-vuln-app` + `lab/out/conn.log`.
- Ekran görüntüsü: **[...]**

## 3. Tespit Aracı (NullForge)
- **Tasarım:** docs/02-tasarim-ve-mimari.md (mimari diyagram + sözde kod).
- **4 kural:** jndi_signature (imza), jndi_obfuscation (imza), jndi_burst (eşik),
  outbound_ldap_rmi (davranış). Her kuralın gerekçesi tasarım dokümanında.
- **Çıktı:** 6 alanlı JSON alarm (timestamp, source, rule_name,
  attack_technique, severity, evidence).
- **Arayüz:** NullForge PySide6 paneli (nullforge_gui.py) aynı motoru kullanır.
- **Örnek alarm çıktısı:**
```json
{"timestamp":"2021-12-10T13:45:30+00:00","source":"...:4","rule_name":"jndi_signature","attack_technique":"T1190","severity":"high","evidence":"[user_agent='${jndi:ldap://...}'] src_ip=45.155.205.233"}
```

## 4. Sonuçlar
- **Yakalama noktası:** İlk HTTP isteği (callback'ten önce) → en erken an.
- **Örnek veri:** attack → 15 alarm (4 kural); clean → 0 alarm.
- **Yanlış pozitif:** 0 (temiz veride `${total}` gibi tuzaklar ayırt edildi).
- **Yanlış negatif:** docs/04'teki 2 atlatma noktası (port/eşik) analiz edildi.
- Tablo: docs/03-tespit-sonuc-tablosu.md. Ekran kaydı: **[...]**

## 5. Atlatma Günü Bulguları
*(Gerçek Gün 6'dan sonra doldurulacak. Hazırlık/öz-değerlendirme:
docs/04-atlatma-oz-degerlendirme.md.)*
- Hangi teknikle atlatıldı: **[...]**
- Neden atlatıldı (analiz): **[...]**
- v2 yaması: davranışsal beyaz liste + burst'ü zenginleştirici yapma.

## 6. Dersler — "O gün orada olsaydım…"
Saldırıyı **1. adımda** (ilk `${jndi:...}` isteği), uygulama dışarı çağrı
yapmadan durdururdum. Kuruma kalıcı öneriler:
1. Log4j'yi yamalı sürüme güncelle / `log4j2.formatMsgNoLookups=true`.
2. Uygulama sunucularından **giden** bağlantıları allow-list ile kısıtla
   (yalnızca DB/cache).
3. WAF + bu log izleme katmanını (NullForge mantığı) sürekli çalıştır.
4. İnternete açık uygulamaların envanterini ve bağımlılık (SBOM) takibini tut.

## 7. Ekler
- Kod deposu: **[GitHub linki]**
- Ekran görüntüleri: **[...]**
- Kaynakça: CVE-2021-44228 (NVD), Apache Log4j güvenlik duyurusu, MITRE ATT&CK
  T1190, kullanılan Docker imajının deposu.
