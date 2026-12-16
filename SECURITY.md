# Güvenlik Politikası / Security Policy

JyuneslyMer bir güvenlik ürünüdür; içindeki bir açık, koruduğu verileri tehlikeye atabilir.
Güvenlik bildirimlerini ciddiye alıyor ve öncelikli olarak ele alıyoruz.

## Desteklenen sürümler

| Sürüm  | Güvenlik düzeltmesi |
| ------ | ------------------- |
| 0.1.x  | Evet                |
| < 0.1  | Hayır               |

Proje henüz 1.0 öncesidir; düzeltmeler yalnızca en son yayımlanan sürüme ve `main` dalına yapılır.

## Bir açığı bildirme

**Lütfen güvenlik açıklarını herkese açık issue, pull request veya tartışma olarak açmayın.**

1. GitHub deposunda **Security → Report a vulnerability** (GitHub *private vulnerability
   reporting*) üzerinden gizli bir bildirim oluşturun.
2. Bildiriminizde şunlar olsun:
   - etkilenen bileşen ve sürüm / commit,
   - açığın türü (ör. kimlik doğrulama atlatma, şifreleme hatası, tespit atlatma, DoS),
   - adım adım yeniden üretme talimatı veya kavram kanıtı (PoC),
   - olası etki ve varsa önerilen düzeltme.
3. Bildirimi aldığımızı **5 iş günü** içinde onaylamayı, ilk değerlendirmeyi **10 iş günü** içinde
   paylaşmayı hedefliyoruz. Bu gönüllü bir üniversite projesidir; süreler garanti değildir.
4. Düzeltme yayımlandıktan sonra (koordineli ifşa) bir GitHub Security Advisory yayımlanır ve
   isterseniz katkınız belirtilir. Varsayılan ifşa süresi en fazla 90 gündür.

Gerçek kişilere ait verilere erişmeyin, verileri değiştirmeyin veya silmeyin; testleri yalnızca
kendi kurduğunuz ortamlarda yapın. İyi niyetle yapılan ve bu kurallara uyan araştırmalar için
hukuki işlem başlatmayız.

### Kapsam

Kapsam içi örnekler:

- ağ geçidi kimlik doğrulama / yetkilendirme atlatma (API anahtarı, yönetici anahtarı, kova izinleri),
- zarf şifreleme (AES-256-GCM) veya anahtar yönetimindeki hatalar,
- yasaklı / kilitli kaynaklara erişimin mümkün olması (ban, lockdown atlatma),
- model dosyası yükleme yoluyla kod çalıştırma (manifest / hash doğrulamasının atlatılması),
- gizli bilgilerin (anahtarlar, token'lar) loglara veya yanıtlara sızması,
- pano (dashboard) üzerinde XSS / CSRF.

Kapsam dışı: yalnızca simüle edilmiş eğitim verisine özgü düşük doğruluk (bunlar normal issue
olarak açılabilir), sosyal mühendislik, fiziksel saldırılar, bilerek güvensiz yapılandırılmış
kurulumlar (ör. `JYM_TRUST_PROXY_HEADERS=true` ile doğrudan internete açılmış ağ geçidi).

> **Tespit atlatma (evasion):** Yapay zekâ modellerini atlatan yeni saldırı desenleri de değerlidir.
> Gerçek bir kurulumu etkiliyorsa gizli bildirin; yalnızca simülatörü ilgilendiriyorsa normal issue açabilirsiniz.

## Güvenli kurulum için kontrol listesi

Ayrıntılar için [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) dosyasına bakın. Özetle:

- Ağ geçidini her zaman **TLS sonlandıran bir ters vekil sunucunun** (reverse proxy) arkasında çalıştırın.
- `JYM_ADMIN_TOKEN` için uzun, rastgele bir değer kullanın (ör. `openssl rand -base64 32`) ve gizli
  yönetim sisteminde saklayın.
- `JYM_MASTER_KEY` değerini (veya `<data_dir>/master.key` dosyasını) **yedekleyin**: kaybedilirse
  şifreli nesneler kurtarılamaz. Anahtarı nesnelerle aynı yerde saklamayın.
- `JYM_TRUST_PROXY_HEADERS=true` yalnızca `X-Forwarded-For` başlığını üzerine yazan güvenilir bir
  vekil arkasında kullanılmalıdır; aksi hâlde istemciler IP / ülke bilgisini sahteleyebilir.
- Model dizini (`JYM_MODEL_DIR`) yalnızca servis hesabı tarafından yazılabilir olmalıdır. Modeller
  joblib (pickle) ile saklanır; manifest SHA-256 doğrulaması bozulmaya karşı korur, ancak hem
  modelleri hem manifesti yeniden yazabilen bir saldırgana karşı korumaz.
- MinIO / S3 kimlik bilgilerini yalnızca ilgili kovalara erişebilen ayrı bir hesapla sınırlayın;
  depolamaya ağ geçidini atlayarak doğrudan erişimi ağ seviyesinde engelleyin.

## English summary

Please **do not** report security vulnerabilities through public issues. Use GitHub's
**Security → Report a vulnerability** (private vulnerability reporting) on this repository and include
the affected version, a reproduction / PoC and the impact. We aim to acknowledge within 5 business days
and to coordinate disclosure within 90 days. Only test against deployments you own. Only the latest
release (0.1.x) and `main` receive security fixes.
