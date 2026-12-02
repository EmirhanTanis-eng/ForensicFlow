# Doğrulama ve yayın hazırlığı

## Testleri çalıştırma

**Windows PowerShell**

```powershell
.\.venv\Scripts\python.exe -m pytest backend -q -rs
.\scripts\Test-WindowsLaunchers.ps1
.\.venv\Scripts\python.exe scripts/benchmark.py
```

Başlatıcı testi geçici bir veri dizini ve boş bir yerel port kullanır. Her iki BAT giriş noktasını çalıştırır, aynı servisi kullandıklarını kontrol eder ve üretim arayüzünü HTTP üzerinden açar. Sentetik bir delille SHA-256 doğrulamasını, teslim zincirini, UTC zaman çizelgesini, CSV’yi ve her iki rapor biçimini sınar. `-NoOpen` seçeneği otomatik testte tarayıcı penceresi açılmasını engeller.

**Kali Linux**

```sh
.venv/bin/python -m pytest backend -q -rs
npm --prefix frontend ci
npm --prefix frontend run build
.venv/bin/python scripts/smoke.py
.venv/bin/python scripts/benchmark.py
```

GitHub Actions iş akışı, Windows testini ve resmi Kali Rolling konteynerinde üretim derlemesiyle aynı uçtan uca testi çalıştırır. Linux işi canlı Windows veri kaynaklarına erişimi kapsamaz. [İş akışı](../.github/workflows/quality.yml) · [Kali konteyner belgesi](https://www.kali.org/docs/containers/using-kali-docker-images/)

Yerel doğrulamada Windows’ta 49 backend testi, üretim derlemesi ve iki BAT dosyasıyla otomatik başlatma testi başarılı oldu. Chrome’da kimlik doğrulaması ve işlem günlüğünde 25 + 6 kayıtla iki yönlü sayfalama sınandı. Önceki doğrulama, dil seçiminin korunmasını ve 16 sayfa görüntüsünün yüklenmesini kapsıyordu.

Kali Linux 2026.3 amd64 sanal makinesinde Python 3.14.7 ve Node.js 24.19.0 ile 47 backend testi geçti. İki test Windows’un yerel Prefetch sıkıştırıcısını veya canlı olay günlüğünü gerektirdiği için atlandı. Üretim derlemesi ve yerel HTTP üzerinden giriş, delil edinimi, bütünlük doğrulaması, teslim zinciri, UTC çizelgesi, CSV, PDF ve DOCX akışı tamamlandı. [Resmi Kali imajları](https://www.kali.org/get-kali/#kali-cloud)

## Gerçek Windows bellek imajıyla çevrimdışı test

Volatility’nin Windows 10 test imajını açın ve eşleşen simge dosyasını simge dizininin `windows/` alt dizinine yerleştirin. İmaj yolunu ve simge dizinini doğrulama betiğine verin. Örnek dosyaları çalışma alanı dışında veya Git tarafından dışlanan `data/` altında tutun. [Volatility test dosyaları ve SHA-256 özetleri](https://github.com/volatilityfoundation/volatility3-test-data/releases/expanded_assets/v0.0.1)

```powershell
.\.venv\Scripts\python.exe scripts/verify_memory.py "data/sample.dmp" "data/offline-symbols"
```

Betik, geçici bir yerel API örneğinde imajı normal delil yükleme yolundan geçirir. Çevrimdışı `windows.info` ve `windows.pslist` çıktılarını, kayıtlı analizleri, teslim zincirini ve iki kopyanın SHA-256 özetini doğrular.

Windows’ta Volatility Foundation’ın `win-10_19041-2025_03.dmp` örneğiyle doğrulama tamamlandı. Sistem bilgisi 24 kayıt, süreç listesi belirlenen 100 kayıt sınırına kadar sonuç üretti. Kaynak, edinim kopyası ve çalışma kopyasının SHA-256 özeti eşleşti. [Örnek ve eşleşen simgeler](https://github.com/volatilityfoundation/volatility3-test-data/releases/expanded_assets/v0.0.1)

## Performans ölçümü

Aynı Windows ortamında, sentetik bir vaka üzerinde alınan medyan süre ve Python tepe tahsisleri aşağıdadır. Süreler kısa test dizilerinden elde edilmiştir. Tepe tahsisi Python tarafından izlenen bellektir. İşletim sistemi önbelleği ve SQLite’ın yerel bellek tahsisleri bu sayıya dahil değildir.

| Senaryo | Önce | Sonra | Python belleği |
| --- | ---: | ---: | ---: |
| 6.005 analizli vaka paneli | 67,15 ms | 7,02 ms | 10,03 → 0,03 MiB |
| 19.000 olaylı çizelgede ilk 50 satır | 220,15 ms | 153,06 ms | 34,21 → 0,25 MiB |
| 128 MiB delil kopyalama ve iki hash ile doğrulama | 766,59 ms | 773,11 ms | 2,01 → 2,01 MiB |

## Yayın öncesi

1. Windows ve Kali işlerinin sonucunu kontrol edin.
2. Eklenecek dosyaları gözden geçirin. Vaka veritabanı, delil kopyaları, raporlar, başlatıcı profilleri, günlükler ve anahtarlar yerel veri dizininde kalmalıdır.
3. Açık kaynak yayın planlanıyorsa proje hak sahipleriyle lisans metnini belirleyin.
4. Ekran görüntülerini güncellerken sentetik kayıtlar kullanın. [Giriş ve rehber önizlemesi](screenshots/login.webp) · [Sayfa görüntüleri](../frontend/public/guide/)
