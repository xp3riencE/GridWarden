# Katkıda Bulunma Rehberi / Contributing

JyuneslyMer'e katkıda bulunmak istediğiniz için teşekkürler! Hata bildirimleri, dokümantasyon
iyileştirmeleri, yeni tespit kuralları, yeni depolama arka uçları ve model geliştirmeleri memnuniyetle
karşılanır. Katılarak [Davranış Kuralları](CODE_OF_CONDUCT.md)'na uymayı kabul etmiş olursunuz.

> Güvenlik açıklarını issue olarak **açmayın**; [SECURITY.md](SECURITY.md) dosyasındaki gizli bildirim
> sürecini izleyin.

## Geliştirme ortamı

Gereksinimler: Python 3.11+ (3.13 önerilir), `git`, isteğe bağlı olarak Docker.

```bash
git clone https://github.com/<kullanici-adiniz>/JyuneslyMer.git
cd JyuneslyMer
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev]"         # veya: make install
```

Sık kullanılan komutlar (`Makefile`):

| Komut         | Açıklama                                                    |
| ------------- | ----------------------------------------------------------- |
| `make lint`   | `ruff check src tests`                                      |
| `make test`   | `pytest` + kapsam (coverage) raporu                         |
| `make train`  | Modelleri simüle trafik üzerinde eğitir, raporu yazdırır    |
| `make serve`  | Ağ geçidini yerelde çalıştırır (http://localhost:8080)      |
| `make demo`   | Çalışan ağ geçidine canlı saldırı demosu uygular            |

## İş akışı

1. Büyük bir değişiklikten önce bir issue açarak fikri tartışın.
2. Depoyu fork'layın ve `main` dalından açıklayıcı bir dal oluşturun (`feat/azure-blob-backend`,
   `fix/ban-ttl-overflow` gibi).
3. Küçük, odaklı commit'ler yapın. Commit mesajları için [Conventional Commits](https://www.conventionalcommits.org/)
   önerilir: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`.
4. `make lint test` komutunun temiz geçtiğinden emin olun.
5. Pull request açın ve şablondaki kontrol listesini doldurun. `CHANGELOG.md` dosyasının
   `[Unreleased]` bölümüne bir satır ekleyin.

## Kod kuralları

- Kod, tanımlayıcılar, docstring'ler ve yorumlar **İngilizce**; kullanıcı dokümantasyonu Türkçe olabilir.
- Her yerde tip ipuçları (type hints); küçük ve tek amaca odaklı modüller.
- Kütüphane kodunda `print()` yok, `logging` kullanın. **Gizli bilgileri (API anahtarları, token'lar,
  ana anahtar) asla loglamayın.**
- Güvenlik öncelikli: girdileri doğrulayın, gizli değerleri `hmac.compare_digest` ile sabit zamanda
  karşılaştırın, güvenilmeyen yollardan pickle yüklemeyin, hata durumunda **kapalı başarısız olun**
  (fail closed).
- `ruff` temiz olmalı; `noqa` yalnızca gerekçesiyle birlikte kullanılmalı.
- Testler deterministik ve hızlı olmalı (rastgelelik için sabit seed, gerçek ağ erişimi yok).

## Özel dikkat gerektiren alanlar

- **`src/jyuneslymer/models.py`, `features.py`, `config.py`, `storage/base.py`** bileşenler arası
  sözleşmedir. Değiştirirken tüm tüketicileri güncelleyin.
- **`FEATURE_NAMES`**: sırasını değiştirmeyin veya yeniden adlandırmayın. Yeni bir özellik eklerseniz
  sona ekleyin ve `FEATURE_VERSION` değerini artırın (eski modeller otomatik olarak reddedilir ve
  yeniden eğitilir). [docs/DETECTION.md](docs/DETECTION.md) dosyasını güncelleyin.
- **Tespit kuralları** (`detection/rules.py`): her kural yüksek kesinlik (precision) hedeflemeli ve
  simülatördeki "zor negatifler" (gece yedeklemesi, ETL, medya yüklemeleri, senkronizasyon
  istemcileri) üzerinde sessiz kalmalıdır. Yeni bir kural eklediğinizde hem pozitif hem negatif test
  yazın ve `jyuneslymer train` raporundaki benign yanlış pozitif oranını kontrol edin.
- **Şifreleme** (`crypto.py`): blob formatı değişikliği yeni bir sürüm baytı gerektirir; eski
  sürümler okunabilir kalmalıdır.

## Yeni bir saldırı senaryosu eklemek

1. `models.AttackType` içine yeni sınıfı ekleyin.
2. `simulator/scenarios.py` içinde etiketli olaylar üreten bir üretici yazın ve `ATTACK_SCENARIOS`
   sözlüğüne kaydedin.
3. Gerekirse `detection/rules.py` içine açıklanabilir bir kural ekleyin.
4. Modelleri yeniden eğitin (`make train`) ve raporu PR açıklamasına ekleyin.
5. İsteğe bağlı: `simulator/live.py` içine canlı demo senaryosu ekleyin.

## English

Contributions are welcome! Set up with `python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"`,
run `make lint test` before opening a PR, keep code/comments in English with type hints, never log
secrets, keep `ruff` clean and tests deterministic. Do not reorder or rename `FEATURE_NAMES`; append new
features and bump `FEATURE_VERSION`. Report security issues privately as described in [SECURITY.md](SECURITY.md).
