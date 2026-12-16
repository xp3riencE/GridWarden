# Değişiklik Günlüğü / Changelog

Bu projedeki tüm önemli değişiklikler bu dosyada belgelenir.
Biçim [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) temellidir ve proje
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) kullanır.

## [Unreleased]

## [0.1.0] - 2026-12-16

İlk herkese açık sürüm / First public release.

### Eklendi / Added

- **Güvenlik ağ geçidi** (FastAPI): S3 uyumlu depolamanın önünde `/v1` nesne API'si (kova oluşturma,
  yükleme, indirme, silme, listeleme); API anahtarı kimlik doğrulaması (`Authorization: Bearer` /
  `X-API-Key`), kova izin listeleri, istek boyutu sınırı, gövde okunmadan önce yapılan kontroller.
- **Zarf şifreleme**: nesne başına rastgele DEK ile AES-256-GCM, ana anahtarla sarılmış DEK,
  `aad = "<bucket>/<key>"` ile nesneye bağlı blob'lar, düz metin SHA-256 bütünlük kontrolü.
- **Davranışsal özellik çıkarıcı**: principal ve IP başına kayan pencerelerle 30 özellik
  (`FEATURE_VERSION = 2`).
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
- **CLI**: `jyuneslymer serve | train | evaluate | keygen | create-key | simulate | demo`.
- **Depolama arka uçları**: yerel dosya sistemi ve S3 uyumlu (AWS S3, MinIO, Ceph, Wasabi, R2).
- **Paketleme**: Dockerfile (çok aşamalı, root olmayan kullanıcı, healthcheck), MinIO ile docker compose,
  GitHub Actions CI (Python 3.11–3.13, ruff, pytest + coverage, Docker derleme), Dependabot, Makefile,
  Türkçe dokümantasyon.

[Unreleased]: https://github.com/xp3riencE/JyuneslyMer/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/xp3riencE/JyuneslyMer/releases/tag/v0.1.0
