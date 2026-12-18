# HTTP API

GridWarden ağ geçidi iki API sunar:

- **İstemci API'si (`/v1`)**: nesne depolama işlemleri. Her istek bir `AccessEvent`'e dönüşür, tespit
  motorundan geçer ve gerekirse engellenir.
- **Yönetici API'si (`/admin`)**: anahtar, uyarı, yasak ve kilit yönetimi; istatistikler. Pano (dashboard)
  bu API'yi kullanır.

Varsayılan adres `http://localhost:8080`. Örneklerde:

```bash
export GW=http://localhost:8080
export ADMIN_TOKEN="$(cat data/admin.token)"   # veya GW_ADMIN_TOKEN değeriniz
```

Tüm hata gövdeleri `{"error": "<mesaj>"}` biçimindedir. Mesajlar sabit ve geneldir: risk skorları, kural
adları, yığın izleri veya arka uç ayrıntıları istemciye asla dönmez (bunlar yöneticiler için uyarılarda
ve olay kayıtlarında bulunur).

---

## Kimlik doğrulama

### İstemci

API anahtarı iki başlıktan biriyle gönderilir:

```http
Authorization: Bearer gw_<key_id>_<secret>
X-API-Key: gw_<key_id>_<secret>
```

- Anahtar biçimi: `gw_<key_id>_<secret>`; `key_id` 12 küçük harfli onaltılık karakter,
  `secret` = `secrets.token_urlsafe(32)`.
- v0.1.0'ın (eski adı JyuneslyMer) ürettiği `jym_<key_id>_<secret>` anahtarları da kabul edilir;
  yeni anahtarlar her zaman `gw_` önekiyle üretilir.
- Veritabanında yalnızca `sha256(secret)` saklanır; karşılaştırma sabit zamanlıdır (`hmac.compare_digest`).
  Düz metin anahtar oluşturulduğunda **bir kez** gösterilir.
- Principal (tespitte kullanılan kimlik) = `key_id`.
- Her kimlik doğrulama hatası bir `AUTH` olayı olarak kaydedilir ve tespit motoruna verilir; bu sayede kaba
  kuvvet ve credential stuffing tespit edilip IP yasaklanır.

### Yönetici

```http
X-Admin-Token: <GW_ADMIN_TOKEN>
```

- Sabit zamanlı karşılaştırılır. `GW_ADMIN_TOKEN` ayarlı değilse yönetici API'si **503** döner
  (devre dışı). `gridwarden serve` token ayarlı değilse bir tane üretip `<data_dir>/admin.token`
  (mod 0600) dosyasına yazar.
- Aynı istemciden 5 dakika içinde 10 hatalı denemeden sonra **429** (`Retry-After` başlığıyla).
- Hatalı/eksik token: **401** `{"error": "admin authentication required"}`.

### İstemci IP'si ve ülke

- `GW_TRUST_PROXY_HEADERS=false` (varsayılan): IP = TCP bağlantısının uç adresi, ülke bilinmiyor.
- `GW_TRUST_PROXY_HEADERS=true`: IP = `X-Forwarded-For` başlığının **ilk** girdisi (geçersizse bağlantı
  adresi), ülke = `X-Geo-Country` (ISO-3166 alfa-2, ör. `TR`). Yalnızca bu başlıkları üzerine yazan
  güvenilir bir ters vekil arkasında veya canlı demo için açın.

---

## İstemci API'si (`/v1`)

| Yöntem   | Yol                                         | Başarı | Açıklama |
| -------- | ------------------------------------------- | ------ | -------- |
| `PUT`    | `/v1/buckets/{bucket}`                      | 201 `{"bucket"}` | Kova oluştur |
| `PUT`    | `/v1/buckets/{bucket}/objects/{key}`        | 201 `{"bucket","key","size"}` | Nesne yükle (ham gövde) |
| `GET`    | `/v1/buckets/{bucket}/objects/{key}`        | 200 ham bayt (`application/octet-stream`) | Nesne indir |
| `DELETE` | `/v1/buckets/{bucket}/objects/{key}`        | 204 | Nesne sil |
| `GET`    | `/v1/buckets/{bucket}/objects?prefix=&limit=&start_after=` | 200 `{"objects":[{"key","size","last_modified"}],"is_truncated","next_start_after"}` | Listele (sayfalı) |

- `{key}` eğik çizgi içerebilir (`reports/2026/q1.pdf`), en fazla 1024 karakter. Kova adları S3
  kurallarını izler (küçük harf, rakam, `.` ve `-`, 3–63 karakter; `GW_S3_BUCKET_PREFIX` ayarlıysa en
  fazla 63 − önek uzunluğu). Arka ucun sınırını aşan adlar (önekle uzayan kova adı, yerel arka uçta
  `PATH_MAX`'ı aşan anahtar yolu) her işlemde 400 döner.
- `limit` 1–1000 (varsayılan 1000), `prefix` ve `start_after` en fazla 1024 karakter. Liste anahtar
  sırasındadır; eşleşen nesne sayısı `limit`'i aşıyorsa `is_truncated: true` ve `next_start_after`
  (sayfanın son anahtarı) döner — sonraki sayfa için `start_after=<next_start_after>` gönderin.
- Yükleme boyutu `GW_MAX_OBJECT_SIZE` (varsayılan 100 MiB) ile sınırlıdır. Kimlik doğrulama ve gövdeden
  bağımsız tüm kontroller **gövde okunmadan önce** yapılır; kimliği doğrulanmamış veya engellenmiş
  istemciler ağ geçidine büyük yükler tamponlatamaz. Eşzamanlı yüklemelerin toplam tamponu
  `GW_MAX_BUFFERED_UPLOAD_BYTES` ile (503), gövdenin gönderilme süresi `GW_UPLOAD_TIMEOUT_SECONDS` ile
  (408) sınırlıdır.
- Gövde geldikten sonra, depolamaya yazmadan hemen önce yasaklar, anahtar iptali ve kova kilidi **yeniden**
  kontrol edilir (silme ve kova oluşturmada da): gövde aktarılırken uygulanan bir sınırlandırma, önceden
  yetkilendirilmiş bir yüklemeyle atlatılamaz.
- Nesneler depolamaya gitmeden önce AES-256-GCM zarf şifrelemesiyle şifrelenir
  (`aad = "<bucket>/<key>"`). Listede ve yanıtlarda `size` düz metin boyutudur (S3 arka ucunda da;
  doğrulanmış zarf uzunluğundan türetilir).
- İstek sırası: yasaklı IP → kimlik doğrulama → yasaklı principal → ad ve kova izin listesi →
  kilit / boyut / kova varlığı → **tespit + yanıt** → (BLOCK değilse) depolama işlemi.

### Hata yanıtları

| Kod | Gövde | Ne zaman |
| --- | ----- | -------- |
| 400 | `{"error":"invalid bucket or object name"}` | Geçersiz kova/nesne adı veya prefix |
| 400 | `{"error":"incomplete request body"}` | İstemci yükleme sırasında bağlantıyı kesti (INFO olarak loglanır) |
| 401 | `{"error":"authentication required"}` | Anahtar yok, hatalı, bilinmiyor veya iptal edilmiş (yükleme gövdesi beklenirken iptal edilmiş olması dahil) |
| 408 | `{"error":"request body timeout"}` | Yükleme gövdesi `GW_UPLOAD_TIMEOUT_SECONDS` içinde tamamlanmadı |
| 403 | `{"error":"request blocked by security policy","event_id":"..."}` | Tespit motoru BLOCK verdi veya IP/principal yasaklı |
| 403 | `{"error":"access to bucket denied"}` | Anahtarın `allowed_buckets` listesinde olmayan kova |
| 404 | `{"error":"not found"}` | Kova veya nesne yok |
| 413 | `{"error":"object too large"}` | `GW_MAX_OBJECT_SIZE` aşıldı |
| 422 | `{"error":"invalid request parameters"}` | Sorgu parametresi doğrulaması |
| 423 | `{"error":"bucket is locked"}` | Kilitli kovaya yazma/silme (okuma ve listeleme serbest) |
| 500 | `{"error":"internal server error"}` | Örn. bütünlük hatası (şifreli blob değiştirilmiş/taşınmış) |
| 502 | `{"error":"storage backend error"}` | Depolama arka ucu hatası |
| 503 | `{"error":"security check unavailable","event_id":"..."}` | Tespit motoru hata verdi → istek reddedilir (fail closed) |
| 503 | `{"error":"server busy, retry later"}` + `Retry-After` | Eşzamanlı yüklemelerin tampon bütçesi dolu |

`event_id`, yöneticinin `GET /admin/events` ve uyarılarda ilgili kararı bulmasını sağlar.

### Örnekler (curl)

```bash
export KEY="gw_..."    # POST /admin/keys veya `gridwarden create-key` çıktısı

# kova oluştur
curl -sS -X PUT "$GW/v1/buckets/finance" -H "Authorization: Bearer $KEY"

# yükle
curl -sS -X PUT "$GW/v1/buckets/finance/objects/reports/q1.pdf" \
     -H "Authorization: Bearer $KEY" --data-binary @q1.pdf

# listele
curl -sS "$GW/v1/buckets/finance/objects?prefix=reports/&limit=50" -H "X-API-Key: $KEY"

# indir
curl -sS -o q1.pdf "$GW/v1/buckets/finance/objects/reports/q1.pdf" -H "Authorization: Bearer $KEY"

# sil
curl -sS -X DELETE "$GW/v1/buckets/finance/objects/reports/q1.pdf" -H "Authorization: Bearer $KEY"
```

---

## Yönetici API'si (`/admin`)

Tüm uç noktalar `X-Admin-Token` ister. `limit` parametreleri 1–1000 aralığındadır (varsayılan 100).

| Yöntem   | Yol                              | Açıklama |
| -------- | -------------------------------- | -------- |
| `POST`   | `/admin/keys`                    | API anahtarı oluştur. Gövde `{"name": "...", "allowed_buckets": ["..."]?}` → 201 `{"key_id","api_key","name","allowed_buckets","created_at"}`. `api_key` yalnızca burada bir kez döner. |
| `GET`    | `/admin/keys`                    | `{"keys": [ApiKey]}` (gizli değer yok) |
| `DELETE` | `/admin/keys/{key_id}`           | Anahtarı iptal et → `{"id","status":"revoked"}` |
| `GET`    | `/admin/alerts?limit=&severity=&unacknowledged_only=` | `{"alerts": [Alert]}`; `severity` ∈ `low, medium, high, critical` |
| `POST`   | `/admin/alerts/{alert_id}/ack`   | Uyarıyı onayla → `{"alert_id","acknowledged":true}` |
| `GET`    | `/admin/bans?active_only=true`   | `{"bans": [Ban]}` |
| `DELETE` | `/admin/bans/{ban_id}`           | Yasağı kaldır → `{"id","status":"lifted"}` |
| `GET`    | `/admin/lockdowns`               | `{"lockdowns": [{"bucket","reason","locked_at"}]}` |
| `DELETE` | `/admin/lockdowns/{bucket}`      | Kova kilidini aç → `{"id","status":"unlocked"}` |
| `GET`    | `/admin/stats?hours=`            | Pano istatistikleri (aşağıda) |
| `GET`    | `/admin/events?limit=&principal=` | `{"events": [...]}` son olaylar ve kararları |
| `GET`    | `/admin/model`                   | Model durumu: `models_ready`, `mode` (`hybrid`/`rules-only`), `feature_version`, `trained_at`, `metrics`, eşikler, `training_in_progress` |

Kaynak bulunamazsa **404** `{"error":"not found"}`.

### Veri modelleri (özet)

`Alert`:

```json
{
  "alert_id": "9f0c...", "created_at": "2026-12-16T21:04:11.120Z", "event_id": "4b1e...",
  "principal": "a1b2c3d4e5f6", "source_ip": "203.0.113.7", "bucket": "finance",
  "attack_type": "data_exfiltration", "severity": "critical", "risk_score": 95.0,
  "verdict": "block",
  "reasons": ["[EXF-002] Bulk download from a new country: 41 reads of 41 objects, 312 MB in the window",
              "AI classifier: data_exfiltration (97% confidence), attack probability 99%",
              "Risk 95/100 -> block"],
  "actions_taken": ["banned IP 203.0.113.7 for 3600s", "banned principal a1b2c3d4e5f6 for 3600s",
                    "revoked API key a1b2c3d4e5f6"],
  "acknowledged": false
}
```

`Ban`: `{"ban_id","kind":"ip|principal","value","reason","created_at","expires_at"}` (`expires_at: null` = kalıcı).

`ApiKey`: `{"key_id","name","created_at","revoked","revoked_reason","allowed_buckets"}` (boş liste = tüm kovalar).

Olay (`/admin/events`): `event_id, timestamp, principal, source_ip, user_agent, action, bucket, object_key,
bytes_transferred, success, country, payload_entropy, label, risk_score, verdict, attack_type,
attack_confidence, anomaly_score, reasons`.

`/admin/stats`:

```json
{
  "total_events": 1234,
  "by_verdict": {"allow": 1180, "alert": 31, "block": 23},
  "by_attack_type": {"normal": 1180, "brute_force": 12, "ransomware": 9},
  "alerts_open": 7, "active_bans": 4, "locked_buckets": 1, "revoked_keys": 2,
  "timeline": [{"bucket_start": "2026-12-16T20:00:00+00:00", "allow": 400, "alert": 3, "block": 0}]
}
```

### Örnekler (curl)

```bash
# anahtar oluştur (yalnızca 'finance' kovasına)
curl -sS -X POST "$GW/admin/keys" -H "X-Admin-Token: $ADMIN_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"name": "muhasebe-uygulamasi", "allowed_buckets": ["finance"]}'

# açık kritik uyarılar
curl -sS "$GW/admin/alerts?severity=critical&unacknowledged_only=true" -H "X-Admin-Token: $ADMIN_TOKEN"

# yasakları listele / kaldır
curl -sS "$GW/admin/bans" -H "X-Admin-Token: $ADMIN_TOKEN"
curl -sS -X DELETE "$GW/admin/bans/<ban_id>" -H "X-Admin-Token: $ADMIN_TOKEN"

# ransomware sonrası kova kilidini aç (önce olayı inceleyin!)
curl -sS -X DELETE "$GW/admin/lockdowns/finance" -H "X-Admin-Token: $ADMIN_TOKEN"

# son 24 saatin istatistikleri, model durumu
curl -sS "$GW/admin/stats?hours=24" -H "X-Admin-Token: $ADMIN_TOKEN"
curl -sS "$GW/admin/model" -H "X-Admin-Token: $ADMIN_TOKEN"
```

---

## Diğer uç noktalar

| Yöntem | Yol        | Açıklama |
| ------ | ---------- | -------- |
| `GET`  | `/healthz` | `{"status":"ok","models_ready":bool,"storage":"local"}` (veya `"s3"`); servisler başlarken 503 `{"status":"starting",...}` |
| `GET`  | `/`        | Güvenlik operasyon panosu (statik HTML, `api/static/`). Giriş için yönetici token'ı istenir; token yalnızca sekmenin `sessionStorage`'ında tutulur. |

OpenAPI şeması `GET /openapi.json` adresindedir. Swagger/ReDoc sayfaları, CDN'den varlık yükledikleri
ve katı İçerik Güvenliği Politikası (CSP) buna izin vermediği için kapalıdır.

## Güvenlik başlıkları

Her yanıt şunları içerir: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, katı `Content-Security-Policy`, `Cross-Origin-Opener-Policy` ve
`Cross-Origin-Resource-Policy: same-origin`, `Permissions-Policy`, `Cache-Control: no-store` (API) /
`no-cache` (pano). CORS yalnızca `GW_ALLOWED_ORIGINS` ayarlanmışsa etkindir.
