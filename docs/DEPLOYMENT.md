# Kurulum ve Dağıtım (Deployment)

> GridWarden araştırma/eğitim amaçlı bir yazılımdır. Üretimde kullanmadan önce bağımsız bir güvenlik
> incelemesinden geçirin ve modelleri kendi trafiğinizle yeniden eğitin.

## 1. Docker Compose (MinIO + ağ geçidi)

En hızlı yol; geliştirme ve demo içindir.

```bash
cp .env.example .env
# .env içinde MINIO_ROOT_PASSWORD (ve isterseniz GW_ADMIN_TOKEN, GW_MASTER_KEY) değerlerini değiştirin
chmod 600 .env
docker compose up -d --build        # veya: make docker-up
docker compose ps                   # ikisi de "healthy" olmalı
docker compose exec gateway cat /data/admin.token   # GW_ADMIN_TOKEN vermediyseniz
```

- Pano: <http://localhost:8080>
- MinIO konsolu: <http://127.0.0.1:9001> — burada nesnelerin yalnızca **şifreli** olarak saklandığını
  görebilirsiniz.
- MinIO S3 portu (9000) yalnızca `127.0.0.1`'e açılır; istemciler ağ geçidini kullanmalıdır.
- Ağ geçidi verileri `gateway-data` adlı volume'dadır (SQLite, modeller, `master.key`, `admin.token`).
  İlk açılışta modeller arka planda eğitilir (makineye bağlı olarak birkaç dakika); bu sürede kurallarla
  koruma aktiftir.

Durdurma: `docker compose down` (volume'lar korunur). Her şeyi silmek için `docker compose down -v`
(**ana anahtar da silinir; şifreli nesneler kurtarılamaz**).

### Canlı saldırı demosu (Docker ile)

Demo coğrafyayı `X-Forwarded-For` / `X-Geo-Country` başlıklarıyla simüle eder:

```bash
GW_TRUST_PROXY_HEADERS=true docker compose up -d
pip install -e .   # demo istemcisi için (yerel Python)
GW_ADMIN_TOKEN="$(docker compose exec -T gateway cat /data/admin.token)" \
  gridwarden demo --url http://localhost:8080
```

Demo bittikten sonra `GW_TRUST_PROXY_HEADERS` olmadan yeniden başlatın.

## 2. Tek konteyner

```bash
docker build -t gridwarden .
docker run -d --name gridwarden -p 8080:8080 -v gridwarden-data:/data \
  -e GW_ADMIN_TOKEN="$(openssl rand -base64 32)" \
  gridwarden
```

İmaj özellikleri: çok aşamalı (multi-stage) `python:3.13-slim`, root olmayan `gridwarden` kullanıcısı
(UID/GID 10001), `[s3]` ekstrasıyla kurulum, `/data` volume'u, `/healthz` üzerinde `HEALTHCHECK`,
`CMD ["gridwarden", "serve"]`.

S3 ile:

```bash
docker run -d -p 8080:8080 -v gridwarden-data:/data \
  -e GW_STORAGE_BACKEND=s3 \
  -e GW_S3_REGION=eu-central-1 \
  -e GW_S3_ACCESS_KEY=... -e GW_S3_SECRET_KEY=... \
  -e GW_S3_BUCKET_PREFIX=acme-gw- \
  -e GW_ADMIN_TOKEN=... -e GW_MASTER_KEY=... \
  gridwarden
```

(`GW_S3_ENDPOINT_URL` boş bırakılırsa AWS S3 kullanılır; MinIO/Ceph/Wasabi/R2 için uç nokta verin.)

## 3. pip ile (yerel / sanal makine)

```bash
python3.13 -m venv .venv && . .venv/bin/activate
pip install ".[s3]"            # geliştirme için: pip install -e ".[dev]"
gridwarden keygen              # ana anahtar üretir → GW_MASTER_KEY olarak saklayın
export GW_DATA_DIR=/var/lib/gridwarden
export GW_ADMIN_TOKEN="$(openssl rand -base64 32)"
gridwarden train               # isteğe bağlı: modelleri önceden eğit ve raporu gör
gridwarden serve
```

İstemci anahtarı oluşturma (sunucu çalışırken veya kapalıyken, aynı `GW_DATA_DIR` ile):

```bash
gridwarden create-key --name muhasebe --bucket finance
```

### systemd örneği

```ini
# /etc/systemd/system/gridwarden.service
[Unit]
Description=GridWarden security gateway
After=network-online.target
Wants=network-online.target

[Service]
User=gridwarden
Group=gridwarden
# GW_* variables; chmod 600
EnvironmentFile=/etc/gridwarden/gridwarden.env
ExecStart=/opt/gridwarden/.venv/bin/gridwarden serve
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/gridwarden

[Install]
WantedBy=multi-user.target
```

## 4. Ters vekil ve TLS

Ağ geçidi düz HTTP konuşur; **TLS'i bir ters vekilde sonlandırın** (nginx, Caddy, Traefik, bulut yük dengeleyici).
Vekil gerçek istemci IP'sini `X-Forwarded-For` başlığına **üzerine yazarak** koymalı (istemcinin gönderdiği
değeri eklemeden). Ancak o zaman `GW_TRUST_PROXY_HEADERS=true` ayarlayın. Ülke bilgisi için vekil (veya
CDN) `X-Geo-Country` başlığını ISO-3166 alfa-2 olarak eklemeli ve istemciden gelen değeri silmelidir.

nginx örneği:

```nginx
server {
    listen 443 ssl http2;
    server_name storage.example.com;
    # ssl_certificate ... ; ssl_certificate_key ... ;
    client_max_body_size 100m;          # GW_MAX_OBJECT_SIZE ile uyumlu

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;    # üzerine yaz, ekleme yapma
        proxy_set_header X-Geo-Country $geoip2_country;   # GeoIP modülü varsa; yoksa bu satırı silin
        proxy_request_buffering off;
    }
}
```

## 5. Üretim kontrol listesi

- [ ] TLS sonlandıran ters vekil; ağ geçidi portu dışarıya kapalı.
- [ ] Depolamaya (MinIO/S3) doğrudan erişim ağ seviyesinde yalnızca ağ geçidine açık; ağ geçidi için
      yalnızca korunan kovalara yetkili ayrı bir S3 kullanıcısı (root hesabı değil).
- [ ] `GW_ADMIN_TOKEN` ve `GW_MASTER_KEY` bir gizli yönetim sisteminde (Vault, AWS Secrets Manager,
      Kubernetes Secret, Docker secrets); `.env` dosyaları 0600.
- [ ] **Ana anahtar yedeklendi** ve nesnelerden ayrı yerde saklanıyor. Kaybedilirse veri kaybedilir.
- [ ] `GW_DATA_DIR` 0700 ve yalnızca servis kullanıcısına ait; model dizini yalnızca servis tarafından yazılabilir.
- [ ] SQLite veritabanının düzenli yedeği (`sqlite3 gridwarden.db ".backup yedek.db"`).
- [ ] `GW_WEBHOOK_URL` ile uyarılar SIEM / sohbet kanalına gidiyor; pano izleniyor.
- [ ] Modeller kurumun kendi trafiğiyle yeniden eğitildi; `gridwarden evaluate` raporu incelendi;
      `GW_ALERT_THRESHOLD` / `GW_BLOCK_THRESHOLD` ayarlandı.
- [ ] NAT/vekil arkasındaki ofis IP'leri için yasak politikası değerlendirildi (`GW_BAN_TTL_SECONDS`).
- [ ] Bağımlılıklar güncel (Dependabot), konteyner imajı düzenli yeniden derleniyor.

## 6. Sınırlamalar

- Tek süreç, tek düğüm: davranışsal durum bellek içidir ve örnekler arasında paylaşılmaz; yatay ölçekleme
  için yapışkan yönlendirme (principal'a göre) gerekir. SQLite küçük/orta ölçek içindir.
- Ağ geçidi kendi REST API'sini sunar; S3 API uyumlu vekil modu yol haritasındadır.

Ortam değişkenlerinin tam listesi için [README](../README.md#yapılandırma) dosyasına bakın.
