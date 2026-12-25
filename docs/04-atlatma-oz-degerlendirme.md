# Atlatma Günü — Öz-Değerlendirme (Gün 6 hazırlığı)

> ⚠️ **Dürüstlük notu:** Gerçek atlatma günü (Gün 6) eğitmenin eşleştirdiği
> sınıf arkadaşınla, onun belirlediği saatte yapılır. Aşağıdakiler **kendi
> aracına karşı yaptığın öz-değerlendirmedir** — raporda bu şekilde, "öz
> değerlendirme / peer-review öncesi hazırlık" diye etiketle. Gerçek günün
> kayıtlarını o gün ekleyeceksin. Bu hazırlık işin yarısını önden bitirir.

Felsefe (yönergeden): *Atlatılmak puan kaybettirmez; atlatmanın nedenini doğru
analiz edip aracı iyileştirmek puan kazandırır.*

## Denenen atlatma teknikleri ve sonuçları

| # | Teknik | Örnek | Araç ne yaptı? | Durum |
|---|--------|-------|----------------|-------|
| 1 | `${lower:}` ile harf parçalama | `${${lower:j}ndi:...}` | `jndi_obfuscation` yakaladı | ✅ Tespit |
| 2 | `${::-x}` varsayılan-değer hilesi | `${${::-j}${::-n}...}` | `jndi_obfuscation` yakaladı | ✅ Tespit |
| 3 | URL-encode | `%24%7bjndi...` | url-decode sonrası `jndi_signature` yakaladı | ✅ Tespit |
| 4 | Standart dışı callback portu | LDAP yerine 8080 | HTTP imzası yakalar ama `outbound_ldap_rmi` **kaçırır** | ⚠️ Kısmi |
| 5 | Çift URL-encode | `%2524%257b...` | normalizer iki kez decode eder → yakalar | ✅ Tespit |
| 6 | Çok yavaş tarama (eşik altı) | 60 sn'de 2 istek | `jndi_burst` kaçırır, ama `jndi_signature` yine yakalar | ⚠️ Kısmi (katman kurtarır) |

## Atlatılan noktaların analizi ve yaması (v1 → v2)

**Zayıflık 4 — standart dışı callback portu:**
`outbound_ldap_rmi` sabit port listesine bakıyor. Saldırgan 8080 gibi yaygın bir
port kullanırsa kaçabilir.
- **Analiz:** Port listesi "izin verilen" değil "bilinen kötü" mantığında; bu
  her zaman eksik kalır.
- **Yama fikri (v2):** Davranışsal temel (baseline) ekle — uygulama normalde
  **yalnızca** DB (5432) / cache (6379) portlarına çıkar. Bu beyaz listenin
  **dışındaki her giden bağlantı** şüpheli sayılır (allow-list yaklaşımı).
  Böylece port ne olursa olsun yakalanır.

**Zayıflık 6 — eşik altı yavaş tarama:**
`jndi_burst` eşiği (5/60sn) aşılmazsa ateşlenmez.
- **Analiz:** Eşik her zaman bir denge; düşürürsen yanlış pozitif artar.
- **Yama fikri (v2):** `jndi_burst`'ü tek başına "yakalayıcı" değil
  "**zenginleştirici**" yap — tekil imza zaten yakalıyor; burst sadece
  önem derecesini yükseltsin (medium → high). Böylece yavaş saldırı da imza ile
  yakalanır, hız bilgisi ek sinyal olur.

> **Sunum cümlesi:** "Aracım iki noktada atlatılabildi; ikisi de tek-kuralın
> doğasından kaynaklanıyordu. İkisini de katmanlı mantık + davranışsal beyaz
> liste ile v2'de kapattım. Gerçek dünyada da hiçbir tespit kusursuz değil;
> önemli olan katman sayısı ve atlatmayı analiz edebilmek."
