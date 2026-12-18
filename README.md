# GridWarden

*Eski adı: JyuneslyMer · formerly JyuneslyMer*

**Bulut depolama için yapay zekâ destekli güvenlik katmanı** — bulutta saklanan verilerin sızdırılmasını,
çalınmasını, fidye yazılımıyla şifrelenmesini ve silinmesini gerçek zamanlı olarak tespit eder ve durdurur.

[![CI](https://github.com/xp3riencE/GridWarden/actions/workflows/ci.yml/badge.svg)](https://github.com/xp3riencE/GridWarden/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

> **Uyarı:** GridWarden bir **araştırma ve eğitim projesidir**. Modeller sentetik (simüle edilmiş)
> trafikle eğitilir. Üretim ortamında kullanmadan önce bağımsız bir güvenlik incelemesinden geçirin,
> modelleri kendi trafiğinizle yeniden eğitin ve eşikleri ayarlayın. Yazılım "OLDUĞU GİBİ", hiçbir garanti
> olmaksızın sunulur (bkz. [LICENSE](LICENSE)).

---

## English summary

GridWarden is an open-source (MIT) **AI-powered protection layer for S3-compatible object storage**.
A security gateway sits in front of the storage; every request becomes an `AccessEvent`, behavioural
features are extracted over sliding windows, and a **hybrid detection engine** — explainable rules +
unsupervised anomaly detection (IsolationForest + autoencoder, calibrated on benign traffic) + a supervised
attack classifier (gradient boosting) — fuses everything into a 0–100 risk score. A response engine then
**blocks the request, bans the IP and the key, revokes compromised keys and locks buckets read-only in
real time**. Objects are **envelope-encrypted with AES-256-GCM** before they reach the cloud, so a stolen
bucket yields only ciphertext. It detects data exfiltration, ransomware, brute force / credential
stuffing, mass deletion, namespace enumeration and credential misuse, ships with a traffic simulator, a
live attack demo, a SOC dashboard, Docker Compose (MinIO) and CI.

Quick start: `docker compose up -d --build` → open <http://localhost:8080>. Docs (Turkish, technical terms in
English): [Architecture](docs/ARCHITECTURE.md) · [Detection](docs/DETECTION.md) · [API](docs/API.md) ·
[Deployment](docs/DEPLOYMENT.md). This is research/education software — review it before production use.

---

## İçindekiler

- [Neye karşı korur?](#neye-karşı-korur)
- [Nasıl çalışır?](#nasıl-çalışır)
- [Özellikler](#özellikler)
- [Hızlı başlangıç](#hızlı-başlangıç)
- [Canlı saldırı demosu](#canlı-saldırı-demosu)
- [API kullanımı](#api-kullanımı)
- [Yapılandırma](#yapılandırma)
- [Proje yapısı](#proje-yapısı)
- [Model metrikleri](#model-metrikleri)
- [Yol haritası](#yol-haritası)
- [Katkıda bulunma](#katkıda-bulunma)
- [Lisans](#lisans)

## Neye karşı korur?

| Tehdit | Örnek | GridWarden'in yanıtı |
| ------ | ----- | --------------------- |
| **Veri sızıntısı / sızdırma (exfiltration)** | Çalınan bir API anahtarıyla yeni bir ülkeden yüzlerce nesnenin indirilmesi | İstek engellenir, IP ve anahtar yasaklanır, anahtar iptal edilir |
| **Fidye yazılımı (ransomware)** | Nesnelerin okunup yerinde yüksek entropili (şifreli) veriyle üzerine yazılması | Engelleme + kova salt okunur kilide alınır |
| **Kaba kuvvet / credential stuffing** | Tek IP'den çok sayıda hatalı anahtar denemesi, farklı anahtarların denenmesi | IP yasaklanır; denemenin ardından gelen başarılı giriş kritik olarak işaretlenir |
| **Toplu silme (mass deletion)** | Ele geçirilmiş bir anahtar veya kötü niyetli içeriden biriyle hızlı ardışık silmeler | Engelleme + anahtar iptali + kova kilidi |
| **Numaralandırma (enumeration)** | Ad alanının agresif listelenmesi, `secrets.env`, `id_rsa` gibi dosyaların yoklanması | Engelleme ve yasak |
| **Kimlik bilgisi kötüye kullanımı** | Geçerli bir anahtarın daha önce hiç görülmemiş bir ülkeden, mesai dışında kullanılması | Uyarı; davranış sürerse engelleme ve anahtar iptali |
| **Depolama hesabının çalınması** | Kovanın doğrudan kopyalanması | Nesneler AES-256-GCM ile şifreli olduğundan yalnızca anlamsız şifreli veri elde edilir |

## Nasıl çalışır?

```mermaid
flowchart LR
    C[İstemci<br/>API anahtarı] --> GW[Güvenlik ağ geçidi<br/>kimlik doğrulama, yasak kontrolü]
    GW --> FX[Özellik çıkarımı<br/>30 davranışsal özellik,<br/>kayan pencereler]
    FX --> R[Kurallar<br/>açıklanabilir]
    FX --> AN[Anomali tespiti<br/>IsolationForest + Autoencoder]
    FX --> CL[Saldırı sınıflandırıcısı<br/>Gradient Boosting]
    R --> FU[Füzyon<br/>risk 0-100]
    AN --> FU
    CL --> FU
    FU -->|ALLOW / ALERT| ENC[AES-256-GCM<br/>zarf şifreleme]
    FU -->|BLOCK| RE[Yanıt motoru<br/>403, IP/anahtar yasağı,<br/>anahtar iptali, kova kilidi]
    ENC --> ST[(Şifreli depolama<br/>MinIO / AWS S3)]
    RE --> DB[(Olaylar, uyarılar,<br/>yasaklar)]
    DB --> DASH[Pano / Dashboard]
    RE -->|webhook| SIEM[SIEM / Slack / Teams]
```

1. **Ağ geçidi** her isteği kimlik doğrular; başarısız denemeler de olay olarak kaydedilir.
2. **Özellik çıkarıcı**, principal (API anahtarı) ve kaynak IP başına 5 dakikalık kayan pencerelerle hız,
   veri hacmi, işlem karışımı, hata oranı, yeni IP/ülke, yazılan verinin entropisi, oku-üzerine-yaz oranı gibi
   30 özellik hesaplar.
3. **Hibrit motor**: kurallar bilinen saldırıları açıklamasıyla yakalar; anomali dedektörü yalnızca normal
   trafikten öğrenip bilinmeyen davranışları puanlar; sınıflandırıcı saldırı türünü tahmin eder.
   Sonuçlar `max(kural_riski, 100·(0.6·p_saldırı + 0.4·anomali) + uzlaşma bonusu)` ile birleştirilir.
   Yalnızca ML kaynaklı engellemeler, davranış sürdüğünde (en az 3 şüpheli olay) devreye girer; tek bir
   tuhaf istek yalnızca uyarı üretir.
4. **Yanıt motoru** kararı uygular. Engellenen istek depolamaya **hiç ulaşmaz**.
5. İzin verilen yazmalar, nesne başına rastgele bir anahtarla **şifrelenerek** depolamaya yazılır.

Ayrıntılar: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) ve [docs/DETECTION.md](docs/DETECTION.md).

## Özellikler

- **Gerçek zamanlı engelleme**: karar depolamaya dokunmadan önce verilir; referans ölçümde toplu yeniden oynatmada olay başına ~0.5 ms tespit süresi.
- **Hibrit yapay zekâ**: açıklanabilir kurallar + IsolationForest/autoencoder anomali tespiti + çok sınıflı
  saldırı sınıflandırıcısı; her kararın insan-okunur gerekçesi (`reasons`).
- **Zarf şifreleme**: AES-256-GCM, nesne başına DEK, nesne yoluna bağlı doğrulanmış veri (bloblar nesneler
  arasında taşınamaz/takas edilemez); depolamada düz metnin hiçbir özeti tutulmaz.
- **Otomatik yanıt**: IP ve anahtar yasakları (TTL), ele geçirilmiş anahtar iptali, fidye yazılımı ve toplu
  silmede kova kilidi, webhook bildirimleri, uyarı tekilleştirme.
- **Güvenlik operasyon panosu**: KPI'lar, zaman çizelgesi, uyarılar, yasaklar, kilitler, anahtarlar, model durumu.
- **Simülatör ve canlı demo**: zor negatifler içeren sentetik etiketli trafik, altı saldırı senaryosu,
  çalışan bir ağ geçidine karşı uçtan uca saldırı demosu.
- **Güvenlik öncelikli tasarım**: anahtarlar yalnızca SHA-256 olarak saklanır, sabit zamanlı
  karşılaştırma, hash doğrulamalı model yükleme, kapalı başarısızlık (fail closed), katı CSP, root olmayan konteyner.
- **Depolama arka uçları**: yerel disk, AWS S3 ve S3 uyumlu servisler (MinIO, Ceph RGW, Wasabi, Cloudflare R2).

## Hızlı başlangıç

### Seçenek 1 — Docker Compose (MinIO + ağ geçidi)

```bash
git clone https://github.com/xp3riencE/GridWarden.git
cd GridWarden
cp .env.example .env          # MINIO_ROOT_PASSWORD vb. değerleri değiştirin
docker compose up -d --build  # veya: make docker-up
docker compose exec gateway cat /data/admin.token   # pano için yönetici anahtarı
```

- Pano: <http://localhost:8080>
- MinIO konsolu: <http://127.0.0.1:9001> (nesnelerin şifreli saklandığını görün)

İlk açılışta modeller arka planda eğitilir (makineye bağlı olarak birkaç dakika). Bu sürede ağ geçidi
kurallarla korumaya devam eder; durum `GET /healthz` → `"models_ready"`.

### Seçenek 2 — pip ile

```bash
git clone https://github.com/xp3riencE/GridWarden.git
cd GridWarden
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"        # S3 için yalnızca çalışma zamanı: pip install ".[s3]"

gridwarden train               # isteğe bağlı: modelleri önceden eğit ve raporu gör
gridwarden serve               # http://localhost:8080
```

`GW_ADMIN_TOKEN` ayarlı değilse `serve` bir yönetici anahtarı üretip `data/admin.token` dosyasına
(mod 0600) yazar: `cat data/admin.token`. Ana şifreleme anahtarı da ilk açılışta `data/master.key`
olarak üretilir — **yedekleyin**, kaybedilirse şifreli nesneler kurtarılamaz.

Diğer komutlar:

```bash
gridwarden keygen                                    # yeni ana anahtar (GW_MASTER_KEY için)
gridwarden create-key --name muhasebe --bucket finance    # istemci API anahtarı (bir kez gösterilir)
gridwarden evaluate                                  # kayıtlı eğitim raporunu yazdır
gridwarden simulate --out events.jsonl --hours 24    # sentetik etiketli veri kümesi
gridwarden --help
```

### Seçenek 3 — Hazır paketler (PyPI / GHCR)

Klonlamadan, yayınlanmış sürümlerle:

```bash
pip install "gridwarden[s3]"        # yalnızca yerel disk için: pip install gridwarden
gridwarden serve

docker pull ghcr.io/xp3rience/gridwarden:latest
docker run -d --name gridwarden -p 8080:8080 -v gridwarden-data:/data ghcr.io/xp3rience/gridwarden:latest
```

Sürüm notları ve wheel/sdist dosyaları: [GitHub Releases](https://github.com/xp3riencE/GridWarden/releases).

## Canlı saldırı demosu

Demo, çalışan bir ağ geçidine HTTP üzerinden gerçek istemciler ve saldırganlar gibi bağlanır: demo
anahtarları ve kovalar oluşturur, meşru trafik üretir, ardından her saldırı senaryosunu kendi saldırgan
adresinden oynatır ve ağ geçidinin saldırıyı kaçıncı istekte durdurduğunu raporlar. Coğrafya
`X-Forwarded-For` / `X-Geo-Country` başlıklarıyla simüle edildiğinden ağ geçidi
`GW_TRUST_PROXY_HEADERS=true` ile başlatılmalıdır.

```bash
# Terminal 1
make serve TRUST_PROXY=true
#   (eşdeğeri: GW_TRUST_PROXY_HEADERS=true gridwarden serve)

# Terminal 2
make demo
#   (eşdeğeri: gridwarden demo --url http://localhost:8080 --admin-token-file data/admin.token)

# yalnızca belirli senaryolar, JSON rapor:
gridwarden demo --admin-token-file data/admin.token --scenario ransomware --scenario brute_force --json
```

Senaryolar: `brute_force`, `data_exfiltration`, `enumeration`, `ransomware`, `mass_deletion`,
`credential_misuse`. Demo, tüm senaryolar engellendiyse ve hiçbir meşru istek yanlışlıkla engellenmediyse
0 çıkış kodu döner. Sonuçları panoda canlı izleyebilirsiniz.

> Demo sırasında `GW_TRUST_PROXY_HEADERS=true` istemcilerin IP'lerini sahtelemesine izin verir; demodan
> sonra bu ayar olmadan yeniden başlatın.

## API kullanımı

Tam referans: [docs/API.md](docs/API.md).

```bash
export GW=http://localhost:8080
export ADMIN_TOKEN="$(cat data/admin.token)"

# 1) Yönetici: istemci anahtarı oluştur (api_key yalnızca bir kez döner)
curl -sS -X POST "$GW/admin/keys" -H "X-Admin-Token: $ADMIN_TOKEN" \
     -H "Content-Type: application/json" -d '{"name": "uygulama", "allowed_buckets": ["finance"]}'
export KEY="gw_..."    # yanıttaki api_key

# 2) İstemci: kova oluştur, yükle, listele, indir, sil
curl -sS -X PUT "$GW/v1/buckets/finance" -H "Authorization: Bearer $KEY"
curl -sS -X PUT "$GW/v1/buckets/finance/objects/reports/q1.pdf" \
     -H "Authorization: Bearer $KEY" --data-binary @q1.pdf
curl -sS "$GW/v1/buckets/finance/objects?prefix=reports/" -H "X-API-Key: $KEY"
curl -sS -o q1.pdf "$GW/v1/buckets/finance/objects/reports/q1.pdf" -H "Authorization: Bearer $KEY"
curl -sS -X DELETE "$GW/v1/buckets/finance/objects/reports/q1.pdf" -H "Authorization: Bearer $KEY"

# 3) Yönetici: uyarılar, yasaklar, istatistikler, model durumu
curl -sS "$GW/admin/alerts?severity=critical" -H "X-Admin-Token: $ADMIN_TOKEN"
curl -sS "$GW/admin/bans" -H "X-Admin-Token: $ADMIN_TOKEN"
curl -sS "$GW/admin/stats" -H "X-Admin-Token: $ADMIN_TOKEN"
curl -sS "$GW/admin/model" -H "X-Admin-Token: $ADMIN_TOKEN"
curl -sS "$GW/healthz"
```

Engellenen bir istek şu yanıtı alır (gerekçeler yalnızca yöneticilere gösterilir):

```http
HTTP/1.1 403 Forbidden
{"error": "request blocked by security policy", "event_id": "4b1e0c..."}
```

Diğer hatalar: `401 authentication required`, `403 access to bucket denied`, `404 not found`,
`413 object too large`, `423 bucket is locked`.

## Yapılandırma

Tüm ayarlar `GW_` önekli ortam değişkenleriyle (veya çalışma dizinindeki `.env` dosyasıyla) yapılır.
Örnek: [.env.example](.env.example).

| Değişken | Varsayılan | Açıklama |
| -------- | ---------- | -------- |
| **Genel** | | |
| `GW_DATA_DIR` | `data` | SQLite veritabanı, yerel nesneler, modeller, `master.key`, `admin.token` |
| `GW_MODEL_DIR` | `<data_dir>/models` | Model dosyaları ve `report.json` (yalnızca servis tarafından yazılabilir olmalı) |
| `GW_LOG_LEVEL` | `INFO` | Ağ geçidi ve uvicorn log seviyesi (`DEBUG`, `INFO`, `WARNING`/`WARN`, `ERROR`, `CRITICAL`) |
| **Depolama** | | |
| `GW_STORAGE_BACKEND` | `local` | `local` veya `s3` |
| `GW_LOCAL_STORAGE_ROOT` | `<data_dir>/objects` | Yerel arka uç dizini |
| `GW_S3_ENDPOINT_URL` | — (AWS) | S3 uyumlu uç nokta, ör. `http://localhost:9000` (MinIO) |
| `GW_S3_REGION` | `us-east-1` | S3 bölgesi |
| `GW_S3_ACCESS_KEY` | — | S3 erişim anahtarı (gizli) |
| `GW_S3_SECRET_KEY` | — | S3 gizli anahtarı (gizli) |
| `GW_S3_BUCKET_PREFIX` | `""` | Arka uçtaki her kova adının önüne eklenir (kova adları en fazla 63 − önek uzunluğu karakter olabilir) |
| **Şifreleme** | | |
| `GW_MASTER_KEY` | — | Url-safe base64, 32 bayt (`gridwarden keygen`). Yoksa `<data_dir>/master.key` üretilir. **Yedekleyin.** |
| **Ağ geçidi / kimlik doğrulama** | | |
| `GW_HOST` | `0.0.0.0` | Dinleme adresi |
| `GW_PORT` | `8080` | Port |
| `GW_ADMIN_TOKEN` | — | `/admin/*` ve pano için. Yoksa admin API 503 döner; `gridwarden serve` bir tane üretir |
| `GW_TRUST_PROXY_HEADERS` | `false` | `X-Forwarded-For` / `X-Geo-Country` başlıklarına güven (yalnızca güvenilir vekil arkasında veya demo) |
| `GW_MAX_OBJECT_SIZE` | `104857600` | Bayt cinsinden en büyük nesne (100 MiB) |
| `GW_MAX_BUFFERED_UPLOAD_BYTES` | `536870912` | Eşzamanlı tüm yüklemelerin bellekte tamponlayabileceği toplam bayt (512 MiB; en az `GW_MAX_OBJECT_SIZE`); aşılırsa 503 + `Retry-After`. Tepe bellek kabaca bu değerin 3 katıdır |
| `GW_UPLOAD_TIMEOUT_SECONDS` | `300` | Bir yükleme gövdesinin gönderilmesi için azami süre (0 = sınırsız); aşılırsa 408 |
| `GW_ALLOWED_ORIGINS` | `[]` | Pano/API için CORS kökenleri (JSON liste) |
| **Tespit** | | |
| `GW_WINDOW_SECONDS` | `300` | Davranışsal özellikler için kayan pencere |
| `GW_ALERT_THRESHOLD` | `50` | Bu risk skorunun (0–100) üstünde uyarı |
| `GW_BLOCK_THRESHOLD` | `80` | Bu risk skorunun üstünde engelleme |
| `GW_AUTO_TRAIN` | `true` | Model yoksa ilk açılışta simüle veriyle (arka planda) eğit |
| `GW_TRAINING_SEED` | `7` | Eğitim simülasyonu seed'i |
| `GW_TRAINING_HOURS` | `24` | Eğitim günü başına simüle saat |
| `GW_TRAINING_USERS` | `40` | Simüle kullanıcı sayısı |
| **Yanıt** | | |
| `GW_BAN_TTL_SECONDS` | `3600` | Geçici yasak süresi; `0` = kaldırılana kadar kalıcı |
| `GW_REVOKE_KEYS_ON_BLOCK` | `true` | Ele geçirme göstergesi olan bloklarda API anahtarını iptal et |
| `GW_LOCK_BUCKET_ON_DESTRUCTIVE_ATTACK` | `true` | Fidye yazılımı / toplu silmede kovayı salt okunur kilitle |
| `GW_WEBHOOK_URL` | — | Uyarıları JSON olarak POST et (Slack/Teams köprüsü, SIEM) |

## Proje yapısı

```text
GridWarden/
├── src/gridwarden/
│   ├── models.py            # ortak veri modelleri (sözleşme)
│   ├── config.py            # GW_* ayarları
│   ├── features.py          # davranışsal özellik çıkarıcı (30 özellik)
│   ├── crypto.py            # AES-256-GCM zarf şifreleme
│   ├── persistence.py       # SQLite: anahtarlar, olaylar, uyarılar, yasaklar, kilitler
│   ├── cli.py               # gridwarden komutu
│   ├── storage/             # base.py, local.py, s3.py
│   ├── detection/           # rules.py, anomaly.py, classifier.py, engine.py, training.py
│   ├── response/            # responder.py, notifier.py
│   ├── simulator/           # traffic.py, scenarios.py, live.py
│   └── api/                 # app.py, v1.py, admin.py, gateway.py, security.py, static/ (pano)
├── tests/                   # pytest testleri
├── docs/                    # ARCHITECTURE, DETECTION, API, DEPLOYMENT
├── .github/                 # CI, Dependabot, issue/PR şablonları
├── Dockerfile               # çok aşamalı, root olmayan imaj
├── docker-compose.yml       # MinIO + ağ geçidi
├── .env.example             # ortam değişkenleri ve gizli bilgiler
├── Makefile                 # install, lint, test, train, serve, demo, docker-up, docker-down
└── pyproject.toml
```

## Model metrikleri

Metrikler `gridwarden train` ile üretilir: modeller 3 simüle günde eğitilir, ardından **farklı seed'lerle
üretilmiş 4 bağımsız günde** (farklı kullanıcılar, IP'ler, nesneler ve saldırı oturumları) tam hibrit motor
(kurallar + ML + füzyon) üzerinden değerlendirilir. Rapor `data/models/report.json` dosyasına yazılır ve
`gridwarden evaluate` ya da `GET /admin/model` ile görüntülenir.

> **Referans çalıştırma** — 2026-12-17, varsayılan ayarlar, scikit-learn 1.10.0, Python 3.13,
> özellik sürümü 3. Değerlendirme: 125 079 olay (103 510 benign), saldırı türü başına 20 oturum
> ("önce bir istek at, sonra bekle" sızdırma ve okumalarla seyreltilmiş toplu silme varyantları dahil).
> Kod geliştikçe sayılar değişebilir; kendi ortamınızda `gridwarden train` çalıştırarak güncelleyin.
> **Bu sayılar simülatöre göredir; gerçek trafikteki başarımı göstermez.**

Benign (meşru) trafik:

| Metrik | Değer | Hedef |
| ------ | ----- | ----- |
| Uyarı oranı (alert) | %0.70 | < %3 |
| Engelleme oranı (block) — yanlış pozitif | %0.26 | < %0.5 |
| Anomali skoru ≥ 0.7 oranı | %0.48 | < %2 |
| Sınıflandırıcı macro F1 | 0.960 | — |
| Tespit süresi (olay başına, canlı / toplu) | ~0.9 ms / ~0.14 ms | — |

Saldırılar:

| Saldırı türü | Engellenen oturum | Olay düzeyinde tespit | Olay recall (block) | İlk bloktan önceki olay (medyan) | Sınıflandırıcı F1 |
| ------------ | ----------------- | --------------------- | ------------------- | -------------------------------- | ----------------- |
| Kaba kuvvet (`brute_force`) | 20/20 | %100 | %98.7 | 2 | 0.997 |
| Veri sızdırma (`data_exfiltration`) | 19/20 | %95 | %90.2 | 3 | 0.926 |
| Numaralandırma (`enumeration`) | 20/20 | %100 | %99.0 | 2 | 0.993 |
| Fidye yazılımı (`ransomware`) | 20/20 | %100 | %94.6 | 5 | 0.952 |
| Toplu silme (`mass_deletion`) | 20/20 | %100 | %93.0 | 3.5 | 0.954 |
| Kimlik bilgisi kötüye kullanımı (`credential_misuse`) | 20/20 | %100 | %97.7 | 1 | 0.903 |

"Olay düzeyinde tespit" = en az bir isteği engellenen saldırı oturumlarının oranı. Eğitim bu makinede
4 çekirdekli bir makinede yaklaşık 47 saniye sürdü. Yöntem ve sınırlamalar: [docs/DETECTION.md](docs/DETECTION.md).

## Yol haritası

- [ ] **Azure Blob Storage ve Google Cloud Storage** arka uçları
- [ ] **S3 API uyumlu vekil modu** (mevcut S3 SDK'ları ve araçları değişiklik yapmadan ağ geçidini kullanabilsin)
- [ ] **AWS CloudTrail / Azure Monitor log alımı** (ağ geçidinden geçmeyen erişimleri de analiz etmek için)
- [ ] **LLM tabanlı uyarı açıklaması** (analist için doğal dilde olay özeti ve önerilen adımlar)
- [ ] **Federe öğrenme** (kurumlar ham veri paylaşmadan ortak model eğitebilsin)
- [ ] **Kubernetes Helm chart**
- [ ] **SIEM entegrasyonları** (Splunk, Elastic, Wazuh, Microsoft Sentinel; syslog/CEF)
- [ ] Kalıcı ve paylaşılan davranış durumu (Redis) ile yatay ölçekleme
- [ ] Ana anahtar için KMS/HSM desteği ve anahtar rotasyonu

## Katkıda bulunma

Katkılarınızı bekliyoruz! Başlamadan önce [CONTRIBUTING.md](CONTRIBUTING.md) ve
[Davranış Kuralları](CODE_OF_CONDUCT.md)'nı okuyun.

```bash
make install   # .venv + pip install -e ".[dev]"
make lint      # ruff
make test      # pytest + coverage
```

Güvenlik açıklarını lütfen herkese açık issue olarak değil, [SECURITY.md](SECURITY.md) dosyasındaki gizli
bildirim süreciyle iletin. Değişiklikler [CHANGELOG.md](CHANGELOG.md) dosyasında izlenir.

## Lisans

[MIT](LICENSE) © 2026 [xp3riencE](https://github.com/xp3riencE)

GridWarden, [xp3riencE](https://github.com/xp3riencE) tarafından geliştirilmiştir. Projeyi beğendiyseniz ⭐ vermeyi unutmayın!

## Sorumluluk reddi

GridWarden, bir üniversite açık kaynak projesi olarak **araştırma ve eğitim amacıyla** geliştirilmiştir.
Tespit modelleri sentetik verilerle eğitilmiştir ve gerçek dünyadaki saldırıların tamamını yakalayacağı
garanti edilmez; yanlış pozitifler meşru kullanıcıları engelleyebilir. Üretim ortamında kullanmadan önce kodu
ve yapılandırmayı bağımsız olarak inceleyin, kendi verilerinizle doğrulayın ve mevcut güvenlik
kontrollerinizin (yedekleme, erişim yönetimi, nesne kilidi/versiyonlama, izleme) **yerine değil, yanında**
kullanın. Yazarlar, yazılımın kullanımından doğabilecek hiçbir zarardan sorumlu değildir.
