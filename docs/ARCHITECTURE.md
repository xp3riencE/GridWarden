# Mimari (Architecture)

GridWarden, S3 uyumlu nesne depolamanın **önüne** yerleşen bir güvenlik ağ geçididir (security gateway).
İstemciler depolamaya doğrudan değil ağ geçidi üzerinden erişir. Ağ geçidi her isteği:

1. kimlik doğrular ve yetkilendirir,
2. bir `AccessEvent`'e dönüştürür,
3. davranışsal özellikler çıkarır,
4. hibrit yapay zekâ motoruyla puanlar (kurallar + anomali tespiti + saldırı sınıflandırıcısı),
5. gerekirse gerçek zamanlı olarak engeller ve tehdidi sınırlandırır (IP/anahtar yasağı, anahtar iptali, kova kilidi),
6. izin verilen yazmaları **zarf şifrelemesiyle** (AES-256-GCM) şifreleyerek depolamaya yazar.

Böylece depolama hesabı ele geçirilse bile saldırgan yalnızca şifreli veri (ciphertext) elde eder;
ağ geçidinden geçen kötü niyetli davranış ise veri sızmadan, şifrelenmeden veya silinmeden durdurulur.

## Bileşen diyagramı

```mermaid
flowchart LR
    C[İstemci / Uygulama<br/>API anahtarı] -->|HTTPS| RP[Ters vekil<br/>TLS, X-Forwarded-For]
    RP --> GW

    subgraph GW[GridWarden ağ geçidi - FastAPI]
        direction TB
        A[Kimlik doğrulama<br/>yasak & izin kontrolü] --> E[AccessEvent]
        E --> FX[FeatureExtractor<br/>kayan pencereler]
        FX --> R[RuleEngine]
        FX --> AN[AnomalyDetector<br/>IsolationForest + Autoencoder]
        FX --> CL[AttackClassifier<br/>Gradient Boosting]
        R --> FU[Füzyon<br/>risk 0..100]
        AN --> FU
        CL --> FU
        FU -->|ALLOW / ALERT| ENC[EnvelopeCipher<br/>AES-256-GCM]
        FU -->|ALERT / BLOCK| RS[Responder]
    end

    RS --> DB[(SQLite<br/>olaylar, uyarılar,<br/>yasaklar, kilitler)]
    RS -->|webhook| SIEM[Slack / Teams / SIEM]
    ENC --> ST[(MinIO / AWS S3<br/>veya yerel disk)]
    DASH[Pano / Dashboard] -->|X-Admin-Token| ADM[/admin API/]
    ADM --> DB
```

## Paket yapısı

| Modül | Sorumluluk |
| ----- | ---------- |
| `models.py` | Ortak veri modelleri (sözleşme): `AccessEvent`, `Action`, `AttackType`, `Verdict`, `Severity`, `RuleHit`, `Detection`, `Alert`, `Ban`, `ApiKey`. |
| `config.py` | `GW_` önekli ortam değişkenlerinden `Settings` (pydantic-settings). |
| `features.py` | Durumlu, thread-safe `FeatureExtractor`: olay → 30 özellikli vektör. Eğitim ve servis aynı kodu kullanır. |
| `crypto.py` | `EnvelopeCipher` (nesne başına rastgele DEK, ana anahtarla sarılmış), anahtar üretme/yükleme, Shannon entropisi. |
| `storage/` | `StorageBackend` soyut sınıfı, `LocalStorage` (dosya sistemi), `S3Storage` (boto3, tembel import), `create_storage(settings)`. Arka uçlar yalnızca şifreli veri görür. |
| `detection/rules.py` | Açıklanabilir, yüksek kesinlikli kurallar. |
| `detection/anomaly.py` | Benign trafikle kalibre edilmiş IsolationForest + autoencoder topluluğu. |
| `detection/classifier.py` | Çok sınıflı saldırı sınıflandırıcısı (HistGradientBoosting). |
| `detection/engine.py` | `DetectionEngine`: özellik → kurallar + ML → füzyon → karar; model yükleme ve bütünlük doğrulaması. |
| `detection/training.py` | `train_models`: simüle trafikte eğitim, bağımsız günlerde uçtan uca değerlendirme, `report.json`. |
| `persistence.py` | `Database` (sqlite3, WAL, kilitli): API anahtarları (yalnızca SHA-256), olaylar, uyarılar, yasaklar, kova kilitleri, istatistikler. |
| `response/` | `Responder` (yanıt politikası), `WebhookNotifier` (arka plan iş parçacığı, sınırlı kuyruk), `NullNotifier`. |
| `simulator/` | Sentetik etiketli trafik (`generate_dataset`), saldırı senaryoları (`ATTACK_SCENARIOS`), canlı demo (`run_live_demo`). |
| `api/` | FastAPI uygulaması: `/v1` istemci API'si, `/admin` yönetici API'si, `/healthz`, pano, güvenlik başlıkları, hata işleme. |
| `cli.py` | `gridwarden` komutları: `serve`, `train`, `evaluate`, `keygen`, `create-key`, `simulate`, `demo`. |

## Bir isteğin yaşam döngüsü

`PUT /v1/buckets/finance/objects/q1.pdf` örneği (`api/gateway.py`):

```mermaid
sequenceDiagram
    autonumber
    participant C as İstemci
    participant G as Ağ geçidi
    participant D as DetectionEngine
    participant R as Responder
    participant DB as SQLite
    participant S as Depolama (S3/MinIO)

    C->>G: PUT + Authorization: Bearer gw_...
    G->>DB: IP yasaklı mı?
    G->>DB: Anahtarı doğrula (sha256, sabit zamanlı)
    alt anahtar geçersiz
        G->>D: AUTH (başarısız) olayı
        G-->>C: 401 (veya kaba kuvvet ise 403 + IP yasağı)
    end
    G->>DB: principal yasaklı mı? kova izinli mi? kova kilitli mi?
    G->>G: gövdeyi oku (boyut sınırı, ortak tampon bütçesi, süre sınırı), Shannon entropisi
    G->>DB: yeniden kontrol: yasak / anahtar iptali / kova kilidi (gövde beklenirken değişmiş olabilir)
    G->>D: evaluate(AccessEvent)
    D-->>G: Detection(risk, verdict, reasons)
    G->>DB: record_event
    G->>R: respond(event, detection)
    alt BLOCK
        R->>DB: IP + principal yasağı, anahtar iptali, kova kilidi
        G-->>C: 403 request blocked by security policy
    else ALLOW / ALERT
        G->>G: AES-256-GCM zarf şifreleme (aad = bucket/key)
        G->>DB: son yeniden kontrol (yasak / iptal / kilit)
        G->>S: put_object(ciphertext, metadata)
        G-->>C: 201 {"bucket","key","size"}
    end
```

Önemli tasarım kararları:

- **Engelleme depolamadan önce yapılır.** BLOCK kararı verilen bir istek depolamaya hiç ulaşmaz; okuma
  isteklerinde karar `head_object` (boyut) sonrası, veri indirilmeden önce verilir.
- **Başarısız denemeler de olaydır.** Hatalı anahtar, izinsiz kova, olmayan nesne, kilitli kovaya yazma gibi
  hatalar kaydedilir ve motora verilir; kaba kuvvet ve yoklama (probing) bu sayede görünür olur.
- **Kapalı başarısızlık (fail closed).** Tespit motoru hata verirse istek 503 ile reddedilir; ML
  puanlaması tek bir olayda başarısız olursa risk alert eşiğine çekilir; bütünlük hatası olan nesne
  döndürülmez (500).
- **Gövde okunmadan önce kontroller.** Kimliği doğrulanmamış veya yasaklı istemciler büyük yüklemeleri
  ağ geçidine tamponlatamaz.

## Şifreleme

`crypto.py` her nesne için rastgele 256-bit bir **veri şifreleme anahtarı (DEK)** üretir, veriyi
AES-256-GCM ile şifreler ve DEK'i ana anahtarla (master key) yine AES-256-GCM ile sarar. Blob formatı:

```text
offset  boyut  alan
0       4      magic "GWD\0"  (v0.1.0 blobları: "JYM\0", hâlâ çözülür)
4       1      sürüm (1)
5       1      algoritma (1 = AES-256-GCM zarf)
6       12     wrap_nonce
18      48     wrapped_dek (32 B anahtar + 16 B etiket)
66      12     data_nonce
78      n+16   ciphertext (+16 B etiket)
```

Başlığın tamamı ve çağıranın verdiği `aad` doğrulanır. Ağ geçidi `aad = "<bucket>/<key>"` kullanır;
böylece bir blob başka bir nesnenin yerine taşınamaz veya takas edilemez. Düz metnin bütünlüğünü GCM etiketi
doğrular; düz metnin anahtarsız bir özeti **saklanmaz** (eski sürümlerin yazdığı `jym-content-sha256`
meta verisi okumada yok sayılır ve nesne yeniden yazılınca kaybolur): depolamayı okuyabilen biri böyle bir
özetle düşük entropili içerik tahminlerini (maaş, evet/hayır) ana anahtar olmadan doğrulayabilir ve aynı
içerikli nesneleri eşleyebilirdi. Boyutlar doğrulanmış zarf uzunluğundan türetilir
(`düz metin = len(blob) − 94`), doğrulanmamış meta veriden değil. AAD sürüm taşımadığından depolamaya yazabilen
biri aynı nesnenin eski bir blobunu geri yükleyebilir; bu tespit edilmez (bkz. DETECTION.md, Sınırlamalar).
Ana anahtar `GW_MASTER_KEY` ile verilir
veya ilk açılışta `<data_dir>/master.key` (mod 0600) olarak üretilir.

## Kalıcılık ve durum

| Durum | Nerede | Yeniden başlatmada |
| ----- | ------ | ------------------ |
| API anahtarları (SHA-256), olaylar, uyarılar, yasaklar, kova kilitleri | SQLite (`<data_dir>/gridwarden.db`, WAL) | Korunur |
| Modeller + `manifest.json` + `report.json` | `<data_dir>/models` | Korunur (hash doğrulamalı) |
| Ana anahtar, yönetici token'ı (ortamdan verilmediyse) | `<data_dir>/master.key`, `admin.token` (0600) | Korunur |
| Kayan pencereler, konum geçmişi, şüphe sayaçları | Bellek | **Sıfırlanır** |
| Yönetici giriş hatası sınırlayıcısı | Bellek | Sıfırlanır |

## Başlangıç sırası

1. `gridwarden serve`: `GW_ADMIN_TOKEN` yoksa üretir/okur, uvicorn'u fabrika moduyla başlatır.
2. `create_app()` lifespan: veri dizini (0700), ana anahtar, depolama, veritabanı, motor, responder.
3. Modeller yüklenir; yoksa ve `GW_AUTO_TRAIN=true` ise **arka planda** eğitilir. Bu sırada ağ geçidi
   kurallarla korumaya devam eder (`/healthz` → `models_ready: false`).

## Pano (dashboard)

`GET /` statik bir SPA sunar (`api/static/index.html`, `app.js`, `style.css`; harici CDN yok, katı CSP).
Yönetici token'ıyla giriş yapılır ve `/admin/*` uç noktalarından KPI'lar, saatlik zaman çizelgesi,
uyarılar (onaylama), yasaklar (kaldırma), kova kilitleri (açma), API anahtarları ve model durumu gösterilir.
