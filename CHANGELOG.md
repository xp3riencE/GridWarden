# Değişiklik Günlüğü / Changelog

Bu projedeki tüm önemli değişiklikler bu dosyada belgelenir.
Biçim [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) temellidir ve proje
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) kullanır.

## [Unreleased]

## [0.2.0] - 2026-12-18

Proje yeniden adlandırıldı: **JyuneslyMer → GridWarden**. İşlevsellik değişmedi; v0.1.0 ile yazılmış
veriler ve API anahtarları çalışmaya devam eder. / The project was renamed from JyuneslyMer to
GridWarden. Functionality is unchanged; data and API keys written by v0.1.0 keep working.

### Değişti / Changed

- **Yeni ad / New name**: PyPI paketi `gridwarden`, komut satırı aracı `gridwarden`, Python paketi
  `gridwarden` (`python -m gridwarden`), Docker imajı `ghcr.io/xp3rience/gridwarden`, depo
  `github.com/xp3riencE/GridWarden` (eski GitHub adresleri yeni depoya yönlendirilir / old GitHub
  URLs redirect).
- **Ortam değişkenleri / Environment variables**: önek `JYM_` yerine `GW_` (ör. `GW_ADMIN_TOKEN`,
  `GW_DATA_DIR`, `GW_MASTER_KEY`). `JYM_*` değişkenleri artık okunmaz / are no longer read.
- **API anahtarları / API keys**: yeni anahtarlar `gw_<key_id>_<secret>` biçiminde üretilir / new keys
  use the `gw_` prefix.
- **Veri biçimleri / Data formats**: SQLite dosyası `<data_dir>/gridwarden.db`; yeni şifreli blob'lar
  `GWD\0` sihirli baytlarıyla başlar (biçim başka açıdan aynı); nesne meta verisi `gw-*` anahtarlarıyla,
  yerel depolama iç dizinleri `.gw-meta` / `.gw-tmp` adlarıyla yazılır.
- **Docker**: konteyner kullanıcısı/grubu `gridwarden` (aynı UID/GID 10001), compose proje adı
  `gridwarden`, MinIO geliştirme varsayılanları `gw-dev-*`, varsayılan kova öneki `gw-`.

### Geriye dönük uyumluluk / Backward compatibility

- v0.1.0'ın ürettiği `jym_...` API anahtarları doğrulanmaya devam eder / keep verifying.
- `<data_dir>/jyuneslymer.db` ilk açılışta (varsa `-wal` / `-shm` dosyalarıyla birlikte)
  `gridwarden.db` olarak yeniden adlandırılır; günlüğe bir INFO satırı yazılır / is renamed on startup.
- `JYM\0` sihirli baytlı eski blob'lar çözülür; `jym-*` meta verisi ve `.jym-meta` dizinindeki yan
  dosyalar okunur; eski nesneler okunabilir, listelenebilir ve silinebilir / old objects stay readable,
  listable and deletable.
- v0.1.0 ile eğitilmiş model paketleri (`jyuneslymer-models` manifesti) yüklenmeye devam eder.

### Geçiş notları / Migration notes

1. Paketi değiştirin / Switch packages: `pip uninstall jyuneslymer && pip install gridwarden`.
   Komut artık `gridwarden` (ör. `gridwarden serve`) / the command is now `gridwarden`.
2. `.env`, systemd birimi, compose dosyaları ve CI'daki tüm `JYM_*` değişkenlerini `GW_*` olarak
   yeniden adlandırın (ör. `JYM_ADMIN_TOKEN` → `GW_ADMIN_TOKEN`) / rename every `JYM_*` variable.
3. Docker: `docker pull ghcr.io/xp3rience/gridwarden:0.2.0`. Veri birimi aynı UID/GID ile kullanılabilir.
   Compose proje adı değiştiği için birim adları da değişir (`gridwarden_gateway-data`); mevcut verilerle
   devam etmek için `docker compose -p jyuneslymer up -d` kullanın veya birimleri kopyalayın. MinIO'daki
   mevcut kovalar için eski öneki koruyun: `GW_S3_BUCKET_PREFIX=jym-` (varsayılan MinIO kimlik bilgilerine
   güvendiyseniz `MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD` değerlerini de eski hâliyle verin) / keep the
   old compose project name, bucket prefix and MinIO credentials to continue with existing data.
4. Veritabanı, ana anahtar, nesneler ve API anahtarları için ek işlem gerekmez / no action needed for the
   database, master key, objects or API keys.
5. PyPI'daki `jyuneslymer` paketi artık güncellenmeyecek / the `jyuneslymer` package on PyPI is no longer
   updated.

## [0.1.0] - 2026-12-17

İlk herkese açık sürüm / First public release.

### Eklendi / Added

- **Güvenlik ağ geçidi** (FastAPI): S3 uyumlu depolamanın önünde `/v1` nesne API'si (kova oluşturma,
  yükleme, indirme, silme, listeleme); API anahtarı kimlik doğrulaması (`Authorization: Bearer` /
  `X-API-Key`), kova izin listeleri, istek boyutu sınırı, gövde okunmadan önce yapılan kontroller.
- **Zarf şifreleme**: nesne başına rastgele DEK ile AES-256-GCM, ana anahtarla sarılmış DEK,
  `aad = "<bucket>/<key>"` ile nesneye bağlı blob'lar (bütünlüğü AES-GCM etiketi sağlar; depolama
  sağlayıcısında düz metinden türetilmiş hiçbir özet tutulmaz).
- **Davranışsal özellik çıkarıcı**: principal ve IP başına kayan pencerelerle 30 özellik
  (`FEATURE_VERSION = 3`); yeni IP/ülkeler ancak yeterli temiz geçmişle "güvenilir" hâle gelir,
  coğrafya bilgisi olmayan kurulumlar için `??` konumu.
- **Hibrit yapay zekâ tespit motoru**: açıklanabilir kurallar (kaba kuvvet, credential stuffing, toplu
  silme, fidye yazılımı, veri sızdırma, numaralandırma, kimlik bilgisi kötüye kullanımı, korelasyon),
  benign trafikle kalibre edilmiş IsolationForest + autoencoder anomali dedektörü, HistGradientBoosting
  saldırı sınıflandırıcısı, risk füzyonu ve yalnızca ML kaynaklı bloklar için kalıcılık şartı.
- **Model bütünlüğü**: SHA-256 manifest, özellik ve scikit-learn sürüm kontrolü; uyuşmayan dosyalar asla
  unpickle edilmez. Modeller yoksa arka planda otomatik eğitim; bu sırada yalnızca kural modu.
- **Otomatik yanıt**: IP ve principal yasakları (TTL), ele geçirilmiş anahtarların iptali, yıkıcı
  saldırılarda kovanın salt okunur kilitlenmesi, uyarı tekilleştirme, webhook bildirimleri.
- **Yönetici API'si ve pano**: anahtarlar, uyarılar, yasaklar, kilitler, istatistikler, olaylar, model
  durumu; Türkçe güvenlik operasyon panosu (katı CSP, harici CDN yok).
- **Simülatör**: kaba kuvvet, sızdırma, numaralandırma, ransomware, toplu silme ve kimlik bilgisi kötüye
  kullanımı senaryoları ile zor negatifler içeren sentetik etiketli trafik; çalışan bir ağ geçidine karşı
  canlı saldırı demosu.
- **Kapsama güvencesi**: yükleme gövdesi okunduktan sonra ve depolamaya yazmadan hemen önce yasak, anahtar
  iptali ve kova kilidi yeniden kontrol edilir; eşzamanlı yüklemeler için toplam bellek bütçesi
  (`JYM_MAX_BUFFERED_UPLOAD_BYTES`, 503) ve gövde zaman aşımı (`JYM_UPLOAD_TIMEOUT_SECONDS`, 408).
- **Listeleme sayfalama**: `start_after` parametresi, `is_truncated` / `next_start_after` alanları.
- **Yayın hattı**: `v*` etiketiyle GitHub Release (wheel + sdist), GHCR Docker imajı (amd64/arm64) ve
  PyPI (Trusted Publishing).
- **CLI**: `jyuneslymer serve | train | evaluate | keygen | create-key | simulate | demo`.
- **Depolama arka uçları**: yerel dosya sistemi ve S3 uyumlu (AWS S3, MinIO, Ceph, Wasabi, R2).
- **Paketleme**: Dockerfile (çok aşamalı, root olmayan kullanıcı, healthcheck), MinIO ile docker compose,
  GitHub Actions CI (Python 3.11–3.13, ruff, pytest + coverage, Docker derleme), Dependabot, Makefile,
  Türkçe dokümantasyon.

[Unreleased]: https://github.com/xp3riencE/GridWarden/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/xp3riencE/GridWarden/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/xp3riencE/GridWarden/releases/tag/v0.1.0
