# Tespit Sonuç Tablosu (Gün 5 — Yeniden Oynatma)

> "Saldırıyı tekrar gerçekleştir, aracın hangi adımda yakaladığını ölç, yanlış
> pozitifleri kaydet."

## Örnek veri seti üzerindeki sonuç

`attack_access.log` + `attack_conn.log` (gerçekçi hacim: ~319 istek, çoğu iyi
huylu) taranınca üretilen **112 alarm** (imza 26, gizleme 73, tarama 6, callback 7):

| Saldırı adımı (payload türü) | Yakalayan kural | Önem | Yakalanma anı |
|------------------------------|-----------------|------|----------------|
| Açık `${jndi:ldap://...}` (User-Agent) | jndi_signature | high | 1. HTTP isteği |
| Açık `${jndi:rmi://...}` (URL parametresi) | jndi_signature | high | 1. HTTP isteği |
| Açık jndi (Referer başlığı) | jndi_signature | high | 1. HTTP isteği |
| `${${lower:j}ndi:...}` (gizlenmiş) | jndi_obfuscation | high | 1. HTTP isteği |
| `${${::-j}${::-n}...}` (gizlenmiş) | jndi_obfuscation | high | 1. HTTP isteği |
| URL-encode `%24%7bjndi...` | jndi_signature | high | 1. HTTP isteği |
| Tek IP'den 6 jndi isteği / 9 sn | jndi_burst | medium | Tarama anında |
| Uygulama → LDAP 1389 (callback) | outbound_ldap_rmi | critical | Sömürü başarısı anı |
| Uygulama → RMI 1099 (callback) | outbound_ldap_rmi | critical | Sömürü başarısı anı |

**Yakalama noktası:** Saldırı **ilk HTTP isteğinde** (callback'ten önce)
yakalanıyor → mümkün olan en erken an. Callback kuralı ayrıca başarıyı da
bağımsız doğruluyor.

## Yanlış pozitif / negatif ölçümü

| Veri seti | Üretilen alarm | Beklenen | Sonuç |
|-----------|----------------|----------|-------|
| attack (saldırılı) | 112 | > 0, 4 kural | ✅ Doğru pozitif |
| clean (temiz) | 0 | 0 | ✅ Yanlış pozitif yok |

Temiz veride `fiyat=${total}` gibi normal şablon ifadeleri ve `log4j güncelleme`
araması gibi tuzaklar **bilinçli** konuldu; araç bunları ayırt ediyor.

## Ekran kaydı için komutlar

```powershell
python detector.py --input sample_data\attack_access.log --conn sample_data\attack_conn.log --pretty
python detector.py --input sample_data\clean_access.log  --conn sample_data\clean_conn.log
python tests\test_detector.py
```

> **Nasıl doldurulur:** Yukarıdaki komutları çalıştırıp ekran görüntüsü/kayıt al
> ve bu tabloyu kendi gözlemlerinle (ör. lab'dan gelen gerçek conn.log) güncelle.
