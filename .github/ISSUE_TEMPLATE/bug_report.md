---
name: Hata bildirimi / Bug report
about: Beklendiği gibi çalışmayan bir şeyi bildirin / Report something that does not work as expected
title: "[BUG] "
labels: bug
assignees: ""
---

<!--
GÜVENLİK AÇIKLARINI BURADA BİLDİRMEYİN. SECURITY.md dosyasındaki gizli bildirim sürecini kullanın.
DO NOT REPORT SECURITY VULNERABILITIES HERE. Use the private process described in SECURITY.md.
Gizli bilgileri (API anahtarları, JYM_ADMIN_TOKEN, JYM_MASTER_KEY, S3 kimlik bilgileri) paylaşmayın.
-->

## Açıklama / Description

Hatanın kısa ve net açıklaması.

## Yeniden üretme adımları / Steps to reproduce

1. ...
2. ...
3. ...

## Beklenen davranış / Expected behaviour

## Gerçekleşen davranış / Actual behaviour

İlgili log satırları (gizli bilgileri maskeleyin):

```text

```

## Ortam / Environment

- JyuneslyMer sürümü veya commit: <!-- jyuneslymer --version -->
- Kurulum: <!-- pip / docker compose / diğer -->
- Depolama arka ucu: <!-- local / s3 (MinIO, AWS, ...) -->
- İşletim sistemi ve Python sürümü:
- `GET /healthz` çıktısı / `models_ready`:

## Tespitle ilgiliyse / If detection-related

- Yanlış pozitif mi (meşru trafik engellendi) yoksa yanlış negatif mi (saldırı kaçtı)?
- İlgili uyarının `reasons` alanı (pano veya `GET /admin/alerts`):

## Ek bilgi / Additional context
