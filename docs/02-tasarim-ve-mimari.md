# Ek · Tasarım ve Mimari Dokümanı — CyberLab

> Gün 3 teslimi: "Aracın neye bakacağına karar verin; girdi, işleme ve çıktı
> akışını çizin; tespit kurallarını sözde kodla yazın."

## 1. Tasarım kararı: Neye bakıyoruz?

Log4Shell iki yerde kaçınılmaz iz bırakır:

1. **Girişte (HTTP):** Payload mutlaka loglanan bir alandan girer
   (`${jndi:...}`). → **İmza + gizleme çözme** ile yakalanır.
2. **Çıkışta (ağ):** Sömürü başarılıysa uygulama **dışarı LDAP/RMI** çağırır.
   → **Davranış** ile yakalanır.

Bu yüzden araç iki veri kaynağını birden okur: **erişim logu** + **giden
bağlantı logu**. İkisi tek başına atlatılabilir; birlikte katmanlı savunma olur.

## 2. Mimari diyagram

```mermaid
flowchart LR
    subgraph Girdi
        A[HTTP erişim logu<br/>access.log]
        B[Giden bağlantı logu<br/>conn.log]
    end

    subgraph detector.py
        P1[Ayrıştırıcı<br/>parse_access / parse_conn]
        N[Normalizer<br/>url-decode + lookup çöz]
        R1["Kural 1: jndi_signature<br/>(imza)"]
        R2["Kural 2: jndi_obfuscation<br/>(imza)"]
        R3["Kural 3: jndi_burst<br/>(eşik)"]
        R4["Kural 4: outbound_ldap_rmi<br/>(davranış)"]
    end

    subgraph Çıktı
        J[JSON alarmlar<br/>timestamp, source, rule,<br/>ATT&CK, severity, evidence]
        G[CyberLab PySide6 paneli]
    end

    A --> P1 --> N
    N --> R1 & R2 & R3
    B --> R4
    R1 & R2 & R3 & R4 --> J --> G
```

## 3. İşleme akışı

1. **Oku & ayrıştır:** Her satır `parse_access_line` / `parse_conn_line` ile
   yapısal sözlüğe çevrilir (IP, zaman, istek, başlıklar / proc, port...).
2. **Normalize et:** Denetlenecek alanlar URL-decode edilir ve Log4j lookup
   sarmalayıcıları (`${lower:}`, `${::-}`...) sökülerek gizlenmiş `jndi`
   açığa çıkarılır.
3. **Kuralları uygula:** 4 kural kayıtlar üzerinde çalışır.
4. **Alarm üret:** Her bulgu zorunlu 6 alanlı JSON nesnesine dönüştürülür.
5. **Sun:** JSON (JSONL/dizi), `--pretty` özet veya PySide6 paneli.

## 4. Kuralların sözde kodu (pseudocode)

```
# Kural 1 — jndi_signature (imza)
for her erişim satırı:
    for alan in {istek, user_agent, referer}:
        if url_decode(alan) içinde "${...jndi" (regex):
            alarm(high, T1190, kanıt=alan)

# Kural 2 — jndi_obfuscation (imza)
for her erişim satırı:
    for alan in {...}:
        if açık jndi YOK  AND  gizleme_işareti(alan)  AND
           normalize(alan) içinde "jndi":
            alarm(high, T1190, kanıt=alan + normalized)

# Kural 3 — jndi_burst (eşik/davranış)
jndi_istekleri = kaynak IP'ye göre grupla
for ip, istekler in gruplar:
    if istekler, herhangi 60 sn penceresinde >= 5 ise:
        alarm(medium, T1190, kanıt=ip + sayı)

# Kural 4 — outbound_ldap_rmi (davranış)
for her bağlantı satırı:
    if proc in {java,...} AND dst_port in {389,636,1389,1099,...}:
        alarm(critical, T1190, kanıt=src->dst:port)
```

## 5. Neden bu dört kural? (gerekçe — rubrikte kritik)

| Kural | Güçlü yanı | Zayıf yanı (bilinçli) |
|-------|-----------|------------------------|
| jndi_signature | En yüksek güven, erken (ilk istek) | Gizleme ile atlatılabilir → Kural 2 kapatır |
| jndi_obfuscation | Encode/lookup varyantlarını yakalar | Tam Log4j yorumlayıcı değil → yeni varyant eklenebilir |
| jndi_burst | Kitlesel taramayı ayırır, düşük gürültü | Tek atışlı hedefli saldırıyı tek başına yakalamaz → Kural 1/4 kapatır |
| outbound_ldap_rmi | HTTP atlatılsa bile başarıyı görür; en kesin kanıt | Standart dışı callback portu kaçabilir → Kural 1/2 kapatır |

**Ana fikir:** Hiçbir kural tek başına kusursuz değil; dördü **katmanlı**
çalışır. Bir katman atlatılırsa diğeri yakalar. Atlatma günü felsefesi de budur.
