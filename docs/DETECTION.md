# Tespit Motoru (Detection Engine)

Bu belge JyuneslyMer'in her isteği nasıl puanladığını, kod ile birebir uyumlu olarak açıklar.
Kaynak dosyalar: `src/jyuneslymer/features.py`, `detection/rules.py`, `detection/anomaly.py`,
`detection/classifier.py`, `detection/engine.py`, `detection/training.py`, `response/responder.py`.

Genel akış:

```text
AccessEvent ──► FeatureExtractor.observe()  (durum güncellenir, 30 özellik)
                    │
                    ├──► RuleEngine.evaluate()          ─► rule_risk
                    ├──► AttackClassifier.predict_proba ─► p_attack, saldırı sınıfı
                    └──► AnomalyDetector.score          ─► anomaly ∈ [0, 1]
                                   │
                              füzyon (fusion) ─► risk 0..100 ─► ALLOW / ALERT / BLOCK
                                   │
                              Responder ─► uyarı, IP/anahtar yasağı, anahtar iptali, kova kilidi
```

Motor (`DetectionEngine`) iş parçacığı güvenlidir (thread-safe) ve ağ geçidi süreci başına bir örnek
çalışır. `evaluate(event)` önce olayı kendi `FeatureExtractor`'ına işler (durumu günceller), sonra puanlar.

---

## 1. Davranışsal özellikler (`FEATURE_NAMES`)

Özellik çıkarıcı **durumludur** (stateful): her *principal* (API anahtarı kimliği, `key_id`) ve her
kaynak IP için kayan bir pencere tutar (`JYM_WINDOW_SECONDS`, varsayılan 300 sn). Aynı kod hem
eğitimde (simüle trafik) hem canlı çıkarımda kullanılır; böylece eğitim ile servis arasında sapma
(training/serving skew) olmaz. Vektör düzeni `FEATURE_VERSION = 2` ile sürümlenir; düzen değişirse
eski modeller yüklenmez.

"Pencere" aksi belirtilmedikçe principal'ın son `window_seconds` saniyesindeki olaylarıdır (bu olay dahil).

| #  | Özellik                     | Anlamı |
| -- | --------------------------- | ------ |
| 0  | `rate_1m`                   | Principal'ın son 60 sn içindeki olay sayısı (bu olay dahil). |
| 1  | `rate_window`               | Penceredeki olay sayısı. |
| 2  | `log_bytes_out_window`      | `log1p(penceredeki başarılı okumalarla dışarı çıkan bayt)`. |
| 3  | `log_bytes_in_window`       | `log1p(penceredeki yazmalarla gelen bayt)`. |
| 4  | `distinct_objects_window`   | Pencerede dokunulan farklı nesne anahtarı sayısı. |
| 5  | `read_ratio`                | Okuma olaylarının penceredeki oranı. |
| 6  | `write_ratio`               | Yazma olaylarının oranı. |
| 7  | `delete_ratio`              | Silme olaylarının oranı. |
| 8  | `list_ratio`                | Listeleme olaylarının oranı. |
| 9  | `failure_ratio`             | Başarısız olayların oranı (principal, pencere). |
| 10 | `ip_failures_window`        | Bu kaynak IP'den (tüm principal'lar) penceredeki başarısız olay sayısı. |
| 11 | `ip_distinct_principals`    | Bu IP'den pencerede görülen farklı principal sayısı (credential stuffing göstergesi). |
| 12 | `mean_write_entropy`        | Penceredeki yazma yüklerinin ortalama Shannon entropisi (bit/bayt, 0..8). |
| 13 | `high_entropy_write_ratio`  | Entropisi ≥ 7.5 bit/bayt olan yazmaların oranı (şifreli/sıkıştırılmış veri ≈ 8.0). |
| 14 | `overwrite_ratio`           | Principal'ın pencerede *okuduğu* anahtarlara yapılan yazmaların oranı (oku → üzerine yaz). |
| 15 | `hour_sin`                  | Günün saatinin (UTC) döngüsel kodlaması, sinüs. |
| 16 | `hour_cos`                  | Günün saatinin döngüsel kodlaması, kosinüs. |
| 17 | `off_hours`                 | 22:00–06:00 UTC arasıysa 1. |
| 18 | `new_ip`                    | Yerleşik bir principal (≥ 20 olay geçmişi) bu IP'yi ilk kez kullandıysa, ilk kullanımdan itibaren 1 saat boyunca 1. |
| 19 | `new_country`               | Aynı mantıkla yeni ülke (ülke bilgisi biliniyorsa). |
| 20 | `distinct_ips_window`       | Principal'ın pencerede kullandığı farklı IP sayısı. |
| 21 | `distinct_countries_window` | Pencerede kullanılan farklı ülke sayısı. |
| 22 | `log_event_bytes`           | `log1p(bu olayda aktarılan bayt)`. |
| 23 | `rate_vs_baseline`          | `rate_window / (principal'ın EWMA hızı + 1)`; EWMA α = 0.02. Ani hızlanmayı ölçer. |
| 24 | `is_failure`                | Bu olay başarısızsa 1. |
| 25 | `is_read`                   | Olay türü okuma ise 1. |
| 26 | `is_write`                  | Yazma ise 1. |
| 27 | `is_delete`                 | Silme ise 1. |
| 28 | `is_list`                   | Listeleme ise 1. |
| 29 | `is_auth`                   | Kimlik doğrulama denemesi ise 1 (yalnızca başarısız denemeler kaydedilir). |

Notlar:

- "Yeni konum" bayrakları, hijack edilmiş oturumun yalnızca ilk isteği değil tamamı işaretlensin diye
  `NOVELTY_SECONDS = 3600` boyunca açık kalır. Henüz 20 olayı olmayan principal'lar için konum
  profili "yerleşik" sayılmaz; bu nedenle yeni anahtarlar için `new_ip`/`new_country` 0'dır.
- Bellek sınırlıdır: principal/IP başına en fazla 5000 olay, en fazla 100 000 principal (aşılırsa en
  uzun süredir pasif olanların %10'u atılır).
- Hafif sıra dışı (out-of-order) olaylar tolere edilir: principal'ın saati geriye alınmaz.

### Türetilmiş sayımlar (`DERIVED_NAMES`)

Oranlar, pencere boyutuyla çarpılarak mutlak sayılara çevrilir (`rules.window_counts`,
`rules.derive_matrix`). Kurallar bu sayıları kullanır; ML modelleri ise 30 özelliğe ek olarak bu 8 sütunu
(`log1p` ölçekli) girdi olarak alır (`anomaly.model_input`):

`reads_window`, `writes_window`, `deletes_window`, `lists_window`, `failures_window`,
`high_entropy_writes_window`, `overwrites_window`, `log_bytes_per_object_window`
(= `log_bytes_out_window − log1p(distinct_objects_window)`, nesne başına indirilen veri; gerçek indirme ile yoklamayı ayırır).

---

## 2. Kurallar (`RuleEngine`)

Kurallar hibrit motorun deterministik, **açıklanabilir** yarısıdır. Her isabet (`RuleHit`) gözlenen
değerleri içeren insan-okunur bir açıklama taşır. Kurallar yüksek kesinlik (precision) için ayarlanmıştır
ve simülatördeki **zor negatiflerde** (gece yedeklemesi binlerce nesne okur, ETL sıkıştırılmış parquet
yazar, medya ekibi görsel yükler, senkronizasyon istemcileri her şeyi yeniden listeler, ofis dosyaları
yerinde düzenlenir) sessiz kalmalıdır. İnce durumlar ML modellerine bırakılır.

Varsayılan eşikler `RuleThresholds` veri sınıfındadır (sayımlar pencere başınadır).

### Kaba kuvvet ve credential stuffing

Yalnızca başarısız `AUTH` olaylarında (BF-000..BF-003):

| Kural  | Ciddiyet | Koşul |
| ------ | -------- | ----- |
| BF-002 | CRITICAL | IP'den ≥ 40 başarısız istek (sürekli kaba kuvvet) |
| BF-001 | HIGH     | IP'den ≥ 6 başarısız istek |
| BF-000 | MEDIUM   | IP'den ≥ 4 başarısız istek |
| BF-003 | HIGH     | IP'den ≥ 5 farklı anahtar denendi **ve** ≥ 4 başarısızlık (credential stuffing) |
| BF-004 | CRITICAL | *Başarılı* istek, aynı IP'den ≥ 6 başarısızlığın hemen ardından ve başarısızlıklar bu principal'ın kendi isteklerinden gelmiyor (principal'ın pencere başarısızlıkları × 2 < IP başarısızlıkları) → muhtemelen ele geçirilmiş anahtar |

### Toplu silme

| Kural   | Ciddiyet | Koşul |
| ------- | -------- | ----- |
| DEL-002 | HIGH     | ≥ 40 silme **veya** (≥ 20 silme ve silme oranı ≥ %50) |
| DEL-001 | MEDIUM   | ≥ 12 silme ve silme oranı ≥ %60 |

### Fidye yazılımı (ransomware)

"Şekil" koşulu: `overwrite_ratio ≥ 0.7` **ve** `high_entropy_write_ratio ≥ 0.9` **ve** `mean_write_entropy ≥ 7.85`.
"Patlama" (burst) koşulu: min(üzerine yazma, yüksek entropili yazma) ≥ 10 **ve** `overwrite_ratio ≥ 0.4`
(kurbanın daha önceki yazmaları oranları seyreltse bile çalışır).

| Kural   | Ciddiyet | Koşul |
| ------- | -------- | ----- |
| RAN-002 | HIGH     | patlama **veya** (şekil ve ≥ 6 üzerine yazma) |
| RAN-001 | MEDIUM   | şekil ve ≥ 4 üzerine yazma |

### Veri sızdırma (exfiltration)

Ön koşul: yeni konum (`new_ip` veya `new_country`) **ve** "gerçek indirme" (nesne başına
`log_bytes ≥ 9.0` ≈ 8 KB) **ve** `failure_ratio < 0.25` (başarısız okumalar numaralandırmadır).

| Kural   | Ciddiyet | Koşul |
| ------- | -------- | ----- |
| EXF-002 | HIGH     | (≥ 40 okuma ve ≥ 30 farklı nesne) **veya** (yeni *ülke*, pencerede ≥ ~800 MB [`log1p ≥ 20.5`] ve ≥ 15 okuma) |
| EXF-001 | MEDIUM   | yeni *ülke* ve ≥ 12 okuma |

Hacim ve MEDIUM yolları yeni **ülke** ister: servisler ve kişiler kendi ülkelerinde meşru olarak yeni IP alır.

### Numaralandırma (enumeration)

`AUTH` dışındaki olaylarda:

| Kural   | Ciddiyet | Koşul |
| ------- | -------- | ----- |
| ENU-002 | HIGH     | ≥ 30 listeleme, listeleme oranı ≥ %30 ve (yeni konum **veya** başarısızlık oranı ≥ %25) |
| ENU-003 | HIGH     | ≥ 10 başarısız istek, başarısızlık oranı ≥ %25 ve IP'den ≥ 5 başarısızlık (nesne yoklama) |
| ENU-001 | MEDIUM   | ≥ 10 listeleme ve (yeni ülke **veya** yeni IP ile başarısızlık oranı ≥ %10) |

### Kimlik bilgisi kötüye kullanımı (credential misuse)

| Kural   | Ciddiyet | Koşul |
| ------- | -------- | ----- |
| CRM-001 | MEDIUM   | Başarılı istek, daha önce hiç kullanılmamış bir ülkeden, mesai dışında (`misuse_requires_off_hours=True`) |
| CRM-000 | LOW      | Başarılı istek yeni bir IP'den ve başka hiçbir kural tetiklenmedi (bilgi amaçlı) |

### Korelasyon

| Kural   | Ciddiyet | Koşul |
| ------- | -------- | ----- |
| COR-001 | CRITICAL | En az bir HIGH isabet var, henüz CRITICAL yok ve (MEDIUM+ isabetler ≥ 2 farklı aileden **veya** yıkıcı bir HIGH isabet yeni konumdan). Aileler: erişim (kaba kuvvet, kötüye kullanım), keşif (numaralandırma), hırsızlık (sızdırma), yıkım (ransomware, toplu silme). |

İsabetler en ciddiden en hafife sıralanır.

---

## 3. Anomali tespiti (`AnomalyDetector`)

Denetimsiz (unsupervised) yarı: yalnızca **benign** trafikten "normal"i öğrenir ve hiçbir kuralın veya
etiketli örneğin öngörmediği saldırıları da işaretleyebilir.

1. Girdi: 30 özellik + 8 türetilmiş sayım.
2. Benign verinin ortalama/standart sapmasıyla standartlaştırma (sabit sütunlar için std tabanı 1e-3),
   `±8` z-skoruna kırpma (tek bir uç özellik baskın olmasın, skorlar sonlu kalsın).
3. İki tamamlayıcı dedektör:
   - **IsolationForest** (100 ağaç, `max_samples=256`): az sayıda eksende uç noktaları izole eder.
   - **Autoencoder** (`MLPRegressor`, gizli katmanlar `32-8-32`, ReLU, early stopping): benign vektörleri
     yeniden üretmeyi öğrenir; tek tek yaygın ama birlikte hiç görülmemiş değer kombinasyonlarında
     yeniden oluşturma hatası (MSE) yüksektir.
4. **Kalibrasyon** (`QuantileCalibrator`), ayrılmış benign bölümde (%20, en az 50 satır): ham skor,
   benign 99.5. persentile kadar ampirik CDF ile `[0, 0.6]` aralığına; ötesinde
   `0.6 + 0.4 · (1 − exp(−(raw − q99.5) / tail))` ile 1'e doğru yumuşakça eşlenir
   (`tail = q99.5 − q50`). Yani **0.6 = "benign olayların en sıra dışı %0.5'i kadar sıra dışı"**,
   1'e yakın değerler benign trafikte görülen her şeyin çok dışındadır.
5. **Birleştirme**: `score = 0.75 · max(a_if, a_ae) + 0.25 · min(a_if, a_ae)`. Maksimum, iki dedektörden
   birinin alarm vermesine izin verir; minimum terimi uzlaşmayı ödüllendirir.

Tek satırlık düşük gecikmeli çıkarım için IsolationForest ve autoencoder numpy ile yeniden uygulanmıştır
(sonuçlar scikit-learn ile aynıdır, testlerde doğrulanır).

## 4. Saldırı sınıflandırıcısı (`AttackClassifier`)

Denetimli (supervised) yarı: `HistGradientBoostingClassifier` (150 iterasyon, öğrenme oranı 0.12,
31 yaprak, `min_samples_leaf=40`, L2 = 1.0) etiketli simüle trafikten olayın hangi `AttackType`'a ait
olduğunu tahmin eder: `normal`, `brute_force`, `data_exfiltration`, `enumeration`, `ransomware`,
`mass_deletion`, `credential_misuse`.

- **Sınıf dengesizliği**: satır ağırlığı `(n_normal / n_sınıf) ** 0.75`. Üs 1 tam dengeleme olurdu;
  biraz daha küçük olması benign sınıfı yanlış pozitif oranını koruyacak kadar baskın tutar.
- **Zor negatifler**: nadir bağlamdaki benign satırlar (kimlik doğrulama hatası veya yeni ülke) ×8,
  yeni IP ×2 ağırlık alır. Böylece sınıflandırıcı "nadirliği" değil saldırı **davranışını** öğrenir
  (nadirlik anomali dedektörünün işidir). Aksi hâlde yurt dışındaki bir yolcunun ilk saati veya yanlış
  yazılmış tek bir anahtar saldırı gibi görünürdü.
- Çıktı: `p_attack = 1 − P(normal)`, en olası sınıf ve güveni, tüm sınıf olasılıkları.
- Tek satırlık çıkarım için ağaçlar numpy dizilerine "derlenir"; sonuç scikit-learn'e karşı prob
  satırlarında doğrulanır, uyuşmazsa scikit-learn'e geri dönülür.

## 5. Füzyon ve karar

`detection/engine.py`:

```text
rule_risk = {CRITICAL: 95, HIGH: 82, MEDIUM: 60, LOW: 35}[en ciddi kural isabeti]   (yoksa 0)
ml_risk   = 100 · (0.6 · p_attack + 0.4 · anomaly)
            + 15 · min(p_attack, anomaly)      eğer p_attack ≥ 0.5 VE anomaly ≥ 0.6  (uzlaşma bonusu)
risk      = clip(max(rule_risk, ml_risk), 0, 100)
verdict   = BLOCK  eğer risk ≥ JYM_BLOCK_THRESHOLD (80)
            ALERT  eğer risk ≥ JYM_ALERT_THRESHOLD (50)
            ALLOW  aksi hâlde
```

- **Yalnızca ML kaynaklı engellemelerde kalıcılık şartı.** HIGH/CRITICAL bir kural hemen engeller
  (82 ≥ 80). Riski blok eşiğinin üzerine *yalnızca* modeller taşıyorsa, motor aynı principal veya
  kaynak IP'den pencere içinde en az `ML_BLOCK_MIN_PRIOR = 2` önceki şüpheli (≥ alert) olay görmeden
  engellemez (mevcut olaydaki bir MEDIUM kural isabeti bir sayılır). O zamana kadar risk blok eşiğinin
  hemen altına (`block − 0.5`) sınırlanır ve karar ALERT olur. Böylece tek bir tuhaf istek — yanlış
  yazılmış bir anahtar, otel ağından ilk istek — otomatik yasağa değil bir uyarıya yol açar.
- **Saldırı türü**: HIGH+ kural varsa onun türü; değilse (karar ALLOW değilse) sınıflandırıcının en
  olası saldırı sınıfı, sonra MEDIUM kural, sonra en olası saldırı olasılığı.
- **Açıklamalar (`reasons`)**: kural açıklamaları, sınıflandırıcı sonucu ve güveni, anomali skoru (IF ve
  AE bileşenleriyle), benign ortalamadan en çok sapan 3 özellik (|z| ≥ 2), ertelenen blok notu ve
  `Risk NN/100 -> verdict`.
- **Bozulmuş mod (degraded)**: model yoksa motor yalnızca kurallarla çalışır ve bunu `reasons` içinde
  belirtir. Bir olayın ML puanlaması hata verirse risk en az alert eşiğine çekilir (insan incelesin;
  sessizce geçmez). Sayısal sorun (NaN/inf) → risk 100 (fail closed). Ağ geçidinde motorun kendisi hata
  verirse istek 503 ile reddedilir.

### Model dosyaları ve bütünlük

Modeller joblib ile `JYM_MODEL_DIR` (varsayılan `<data_dir>/models`) içine, `manifest.json` ile birlikte
kaydedilir. Manifest; özellik sürümünü ve adlarını, scikit-learn sürümünü, eğitim zamanını, her dosyanın
SHA-256 özetini ve benign profilini (ortalama/std) içerir. Yüklemede herhangi biri uyuşmazsa model
"yok" sayılır; **özeti uyuşmayan dosya asla unpickle edilmez**, symlink'ler reddedilir, boyut sınırları
uygulanır. Manifest bozulmaya, yarım yazmaya ve dosya değişimine karşı korur; hem modelleri hem manifesti
yeniden yazabilen bir saldırgana karşı korumaz — model dizini yalnızca servis hesabı tarafından yazılabilir olmalıdır.

`bootstrap()`: modelleri yükler; yoksa/uyumsuzsa ve `JYM_AUTO_TRAIN=true` ise eğitir ve kaydeder; aksi
hâlde yalnızca kural modu. Ağ geçidi eğitimi arka planda yapar; bu sırada kurallarla koruma aktiftir.

## 6. Eğitim ve değerlendirme (`train_models`)

1. **Eğitim verisi**: 3 bağımsız simüle gün (`JYM_TRAINING_SEED`, `JYM_TRAINING_HOURS`,
   `JYM_TRAINING_USERS`), tür ve gün başına 8 etiketli saldırı oturumu.
2. **Uydurma**: anomali dedektörü yalnızca benign satırlarda (en fazla 80 000), sınıflandırıcı tüm satırlarda.
3. **Kaydetme**: modeller + manifest.
4. **Değerlendirme**: farklı seed'lerle 4 *bağımsız* gün (farklı kullanıcılar, IP'ler, nesneler, saldırı
   oturumları; tür ve gün başına 5 oturum). Kaydedilen modeller yeni bir `DetectionEngine`'e yüklenir ve
   trafik tam hibrit motordan geçirilir. Raporlanan metrikler:
   - sınıflandırıcının tek başına sınıf başına precision / recall / F1 ve macro F1,
   - benign trafikte alert ve block oranı (ayrıca, saldırı altındaki anahtarın kendi meşru isteklerinin
     hariç tutulduğu "kirlenmemiş" oranlar),
   - saldırı türü başına olay düzeyinde block recall, **olay (incident) düzeyinde tespit** (en az bir
     BLOCK alan saldırı oturumlarının payı) ve ilk bloktan önce görülen olay sayısının medyanı.
5. `report.json` modellerin yanına yazılır; özet metrikler manifeste eklenir (`GET /admin/model`).

Hedefler (`TARGETS`): benign block oranı < %0.5, benign alert oranı < %3, benign olayların
anomali ≥ 0.7 oranı < %2, olay düzeyinde tespit ≥ %90 (credential misuse için ≥ %70).

```bash
jyuneslymer train          # eğit, raporu yazdır
jyuneslymer evaluate       # kayıtlı report.json'u yeniden yazdır
```

## 7. Yanıt politikası (`Responder`)

| Karar  | Eylem |
| ------ | ----- |
| ALLOW  | Hiçbir şey. |
| ALERT  | İstek geçer; eylemsiz bir `Alert` kaydedilir ve bildirimciye (webhook) gönderilir. |
| BLOCK  | İstek depolamaya dokunulmadan **403** ile reddedilir ve tehdit sınırlandırılır (aşağıda). |

BLOCK sınırlandırma adımları (her biri bağımsız; biri başarısız olursa diğerleri yine denenir):

1. Kaynak IP `JYM_BAN_TTL_SECONDS` süreyle (0 = kaldırılana kadar kalıcı) yasaklanır. Loopback ve
   belirtilmemiş adresler asla yasaklanmaz (operatörü veya aynı makinedeki ters vekili kilitlememek için).
2. Principal (API anahtarı kimliği) aynı süreyle yasaklanır; `anonymous` ve **doğrulanmamış**
   principal'lar hariç. Başarısız bir `AUTH` olayı istemcinin *iddia ettiği* anahtar kimliğini taşır;
   `key_id` gizli olmadığından, bunu yasaklamak herkesin birkaç hatalı istekle meşru sahibi kilitlemesine
   izin verirdi. Bu durumda saldırgan IP yasağıyla durdurulur.
3. `JYM_REVOKE_KEYS_ON_BLOCK=true` ve saldırı anahtarın ele geçirildiğini gösteren bir sınıftaysa
   (veri sızdırma, ransomware, toplu silme, credential misuse) doğrulanmış, mevcut anahtar **iptal edilir**.
4. `JYM_LOCK_BUCKET_ON_DESTRUCTIVE_ATTACK=true` ve saldırı yıkıcıysa (ransomware, toplu silme) hedef
   kova **salt okunur kilide** (lockdown) alınır; operatör açana kadar yazma/silme 423 döner.

Zaten yürürlükte olan eylemler tekrarlanmaz. Blok uyarılarının ciddiyeti en az HIGH'tır. Aynı
`(principal, IP, saldırı türü)` için son 60 sn içinde uyarı varsa, yeni bir eylem veya ALERT→BLOCK
yükselmesi olmadıkça yeni uyarı satırı oluşturulmaz (de-duplication). Bildirimci hataları istek işlemeye
asla yansımaz. Yasaklı bir kaynaktan gelen istekler yeniden değerlendirilmeden 403 ile reddedilir ve kaydedilir.

## 8. Sınırlamalar

Bu bir araştırma/eğitim prototipidir. Bilinen sınırlamalar:

- **Sentetik eğitim verisi.** Modeller simülatörün ürettiği trafikle eğitilir ve değerlendirilir.
  Raporlanan metrikler simülatöre göredir; gerçek kurumların trafiği farklıdır. Gerçek kullanımda modeller
  kurumun kendi (etiketli/temizlenmiş) trafiğiyle yeniden eğitilmeli ve eşikler ayarlanmalıdır.
- **Kavram kayması (concept drift).** Kullanıcı davranışı zamanla değişir (yeni ekipler, yeni iş akışları,
  mevsimsellik). Modeller otomatik olarak yeniden eğitilmez; benign profil eskir. Periyodik yeniden eğitim
  ve yanlış pozitif oranının izlenmesi gerekir.
- **Düşmanca atlatma (adversarial evasion).** Pencereyi ve eşikleri bilen sabırlı bir saldırgan "düşük ve
  yavaş" hareket edebilir (ör. 5 dakikada 11 silme, saatlere yayılmış sızdırma), yüksek entropili
  şifrelemeyi düşük entropili kodlamayla (base64 vb.) gizleyebilir veya birden çok anahtar/IP arasında yük
  dağıtabilir. Açık kaynak olduğundan kurallar bilinir; ML katmanı ve kalıcılık mantığı bunu zorlaştırır
  ama imkânsız kılmaz.
- **NAT ve paylaşılan IP'ler.** Ofis NAT'ı, kurumsal vekil veya CGNAT arkasındaki birçok kullanıcı tek IP
  paylaşır. IP tabanlı özellikler (`ip_failures_window`, `ip_distinct_principals`) ve IP yasakları
  meşru kullanıcıları etkileyebilir (yanlış pozitif / toplu kilitlenme). Aynı şekilde VPN veya seyahat
  yeni ülke/IP sinyali üretir.
- **Bellek içi pencereler.** Davranışsal durum (kayan pencereler, konum geçmişi, şüphe sayaçları) yalnızca
  bellekte tutulur ve **yeniden başlatmada sıfırlanır**; yeniden başlatma sonrası yerleşik principal'lar
  bir süre "yeni" görünür ve yeniden başlatma sırasında süren bir saldırının geçmişi unutulur. Yasaklar,
  uyarılar ve kilitler SQLite'ta kalıcıdır. Birden fazla ağ geçidi örneği durum paylaşmaz.
- **Coğrafi bilgi.** Ülke yalnızca güvenilir bir vekilin `X-Geo-Country` başlığından gelir
  (`JYM_TRUST_PROXY_HEADERS=true`); aksi hâlde ülke özellikleri ve ilgili kurallar devre dışı kalır.
- **İçerik görünürlüğü.** Entropi yalnızca ağ geçidinden geçen yazmalarda hesaplanır; depolamaya ağ
  geçidini atlayarak doğrudan yapılan erişimler görülmez (bu yüzden depolama ağ seviyesinde
  izole edilmelidir).
- **Ölçek.** SQLite ve tek süreçlik durum küçük/orta ölçekli kurulumlar içindir.
