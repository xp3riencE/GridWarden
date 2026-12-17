# Değişiklik Günlüğü / Changelog

Bu projedeki tüm önemli değişiklikler bu dosyada belgelenir.
Biçim [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) temellidir ve proje
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) kullanır.

## [Unreleased]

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

[Unreleased]: https://github.com/xp3riencE/JyuneslyMer/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/xp3riencE/JyuneslyMer/releases/tag/v0.1.0
