# FORENSICFLOW

FORENSICFLOW, dijital adli incelemeler için tasarlanan yerel bir çalışma alanıdır. Vaka ve delil yönetimi, Windows ve tarayıcı artefaktları, disk ve bellek imajları ile YARA incelemelerini aynı vakada birleştirir.

## Windows’ta hızlı başlatma

- **FORENSICFLOW-Web.bat** varsayılan tarayıcıda yerel FORENSICFLOW sayfasını açar.
- **FORENSICFLOW-App.bat** Microsoft Edge veya Google Chrome ile adres çubuğu bulunmayan bir uygulama penceresi açar.

İki başlatıcı yerel `http://127.0.0.1:8765/` adresini ve aynı vaka veritabanını kullanır. İlk açılışta Python 3.11+ ve npm içeren desteklenen bir Node.js sürümü gerekir. Başlatıcı eksik bağımlılıkları kurar ve arayüzü derler. Yerel sunucu pencere kapatıldığında arka planda kalır. Başlatma günlükleri `data/launcher/` dizinindedir. Gerekirse başlatmadan önce `FORENSICFLOW_PORT` ile farklı bir yerel bağlantı noktası seçilebilir.

## Giriş ve dil

İlk girişte kullanıcı adı **admin**, şifre **admin**. Vaka verilerine erişmek için giriş yapın. Daha önce başlatılmış eski bir yerel sunucu varsa, aktif işlemleri bitince o sunucuyu durdurup BAT dosyasını yeniden çalıştırın. Başlatıcı, eski sürümü algıladığında bağlantı noktası ve varsa işlem numarasını gösterir.

FORENSICFLOW yerel kullanım içindir. Gerçek delil içeren bir çalışma alanında, sunucuyu açmadan önce `FORENSICFLOW_ADMIN_PASSWORD` ortam değişkenine bir şifre atayabilirsiniz. Oturum süresi sekiz saattir. Sunucu yeniden başlatıldığında yeniden giriş gerekir.

Giriş ekranında 16 sayfanın görevini anlatan bir rehber bulunur. **Ayarlar → Arayüz dili** bölümünden veya giriş ekranından **Türkçe** ve **English** arasında geçiş yapılabilir. Seçim tarayıcıda saklanır. Delil metinleri, kayıtlı analiz verileri ve rapor çıktıları kaynak dilinde kalır.

![FORENSICFLOW giriş ekranı ve sentetik sayfa rehberi](documentation/screenshots/login.webp)

[Örnek gösterge paneli](frontend/public/guide/dashboard.webp) · [Vaka yönetimi](frontend/public/guide/cases.webp) · [Zaman çizelgesi](frontend/public/guide/timeline.webp)

## Aşama 1

- SQLite üzerinden vaka ve delil sayıları, analiz durumları ve delil bütünlüğü.
- Son vakalar, deliller, analizler ve faaliyetler.
- 7, 30 ve 90 günlük tamamlanan analiz grafiği.
- API ve veritabanı durumu, isteğe bağlı araçların yerel tespiti.
- Kayıt yok, API erişilemiyor ve modül hazır değil durumları.

İlk açılışta veritabanı boştur. Çalışma alanı loopback üzerinden yerel kullanım için yapılandırılmıştır.

## Aşama 2

1. **Case Management** ekranında vaka oluşturun. Ad, numara veya incelemeci ile arayın, durum ve önceliğe göre filtreleyin. Vaka ayrıntılarında tarihçeyi, bağlı delilleri ve analizleri açabilirsiniz. Bağlı delil veya analizi bulunan vakalar silinemez.
2. **Evidence Collection** ekranında dosyaları veya bir klasörü seçin. Klasördeki dosyalar göreli yollarıyla ayrı delil kayıtları oluşturur. Disk ve bellek imajlarını, USB veri kopyalarını, log ve arşivleri dosya olarak alabilirsiniz. Bu aşamada disk ya da bellek imajı yakalama işlemi yoktur.
3. **Hash Analyzer** ekranında aynı anda 20 çalışma kopyasına kadar MD5, SHA-1, SHA-256 ve SHA-512 hesaplayın. Sonuçları ve geçmişi CSV olarak dışa aktarabilir, iki hash değerini karşılaştırabilirsiniz. Çalışma kopyasının ilk SHA-256 değerine göre doğrulaması **Evidence Collection** ekranındadır.
4. **File Analyzer** ekranında dosya imzasını, uzantı uyumunu, MIME bilgisini, zaman damgalarını, hash’leri, desteklenen görsellerde EXIF verisini ve ilk 4 MiB içindeki örnek ASCII ve UTF-16LE dizeleri inceleyin.

Tarayıcı dosyanın tam kaynak yolunu ve kaynak oluşturulma veya erişim zamanlarını uygulamaya vermez. Tek dosya için kaynak yolu elle girebilirsiniz. Dosya analizi, tarayıcının bildirdiği kaynak değiştirilme tarihini ve çalışma kopyasının zaman damgalarını ayrı gösterir.

## Aşama 3

Önce artefaktları **Evidence Collection** ekranında vakaya ekleyin. Analizler kopya üzerinden çalışır ve sonuçlar vaka geçmişine kaydedilir.

- **Windows Forensics** SYSTEM, SOFTWARE, SAM ve NTUSER.DAT kovanlarını, EVTX dosyalarını, Prefetch, LNK ve Geri Dönüşüm Kutusu `$I` kayıtlarını işler. Canlı Registry ve Windows olay günlükleri ancak ekrandaki kullanıcı onayından sonra okunur. Erişim başlatan hesabın izinleriyle sınırlıdır.
- **USB Forensics** SYSTEM kovanından veya yerel Windows Registry’den USB ve USBSTOR örneklerini çıkarır. İlk kurulum, son bağlanma ve son ayrılma ayrı alanlardır. İlk bağlantı veya tam oturum geçmişi kaynakta bulunmuyorsa boş kalır.
- **Browser Forensics** Chromium tabanlı Chrome ve Edge ile Firefox’un kopyalanmış profil artefaktlarını okur. `History`, `Cookies`, `Bookmarks`, `places.sqlite` ve `cookies.sqlite` desteklenir. Varsa eşleşen `-wal` dosyasını aynı vaka ve kaynak klasör yapısıyla ekleyip seçin. Çerez değerleri ve oturum anahtarları sonuçlara dahil edilmez. Firefox arama terimleri tanınan arama URL’lerinden çıkarıldığında kaynaklarıyla işaretlenir.

Sonuçları tablo veya UTC zaman çizelgesi olarak inceleyebilir, arama ve tarih filtreleri uygulayabilir ve görünen kayıt kümesini CSV olarak dışa aktarabilirsiniz. Birleşik vaka zaman çizelgesi Aşama 5 kapsamındadır. Dirty Registry kovanlarının işlem günlükleri yeniden oynatılmaz. LNK hedefi yalnızca ID listesinde kayıtlıysa hedef yolunun çözümü yapılmaz.

## Aşama 4

İsteğe bağlı analiz motorlarını mevcut Python ortamına kurun.

```powershell
.\.venv\Scripts\python.exe -m pip install -r backend/requirements-analysis.txt
```

Kali Linux’ta aynı komut için `.venv/bin/python` yolunu kullanın. Kurulumdan sonra modül ekranı motor durumunu gösterir.

- **Disk Image Analysis** RAW/DD ve E01 görüntülerini SHA-256 ile doğrular. Bölümleri, desteklenen dosya sistemlerini, klasör ve dosya kayıtlarını ve ayrıştırıcının görebildiği silinmiş adları listeler. Gerekirse bölümün bayt ofsetini seçin. Parçalı E01 için ilk parçayı ve aynı kaynaktan gelen sıralı parçaları ekleyin. Silinmiş giriş listesi dosya içeriği kurtarma işlemi yapmaz.
- **Memory Forensics** Volatility 3 ile Windows bilgisi, süreç listesi ve ağacı, ağ nesneleri ve soketler, çekirdek modülleri, DLL’ler, komut satırları ve konsol geçmişini inceler. Süreç inceleme modu aktif liste ile havuz taraması arasındaki farkları aday bulgu olarak gösterir. Volatility çevrimdışı çalışır. Gerekirse uyumlu yerel sembol dizinini sunucuyu başlatmadan önce `FORENSICFLOW_VOLATILITY_SYMBOLS` ortam değişkeniyle tanımlayın.
- **YARA Scanner** bir veya birden çok UTF-8 kural dosyasını ve vakaya alınan dosyaları seçerek çalışır. Klasör seçimi, daha önce klasör olarak alınan dosyaları topluca ekler. Dış `include` yönergeleri kapalıdır. Her dosyanın tarama durumu ve kural eşleşmeleri CSV’ye aktarılabilir.

Disk ve bellek analizlerinde seçilen dosyaların toplam sınırı varsayılan olarak 16 GiB’dır. Bunu `FORENSICFLOW_MAX_MEDIA_BYTES` ile, dosya başına delil alım sınırını ise `FORENSICFLOW_MAX_UPLOAD_BYTES` ile değiştirebilirsiniz. Analiz doğrulanmış geçici bir kopya kullanır. YARA bir çalıştırmada en fazla 40 hedef, dosya başına 64 MiB, toplamda 512 MiB ve sekiz kural dosyası kabul eder.

## Aşama 5

- **Timeline Analysis** vakadaki Windows olaylarını, USB, tarayıcı, Prefetch, LNK ve Registry kayıtlarını ve dosya zaman damgalarını birleştirir. Kaynak, tür, tarih ve metne göre filtrelenebilir. Bilinen zamanlar UTC olarak gösterilir. Kaydedilmiş orijinal ofset varsa kaynak ayrıntılarında görülebilir. Zamanı belirsiz kayıtların tarih alanı boş kalır. CSV aktarımı filtrelenmiş sonuçları içerir.
- **Chain of Custody** edinim, analiz ve doğrulama işlemlerini kaydeder. Manuel teslim, erişim ve saklama kayıtları eklenebilir. **Settings** ekranından bir operatör adı tanımlanabilir. Bu ad beyan niteliğindedir. Eski deliller bir sonraki işlemde geçmiş zaman uydurulmadan zincire dahil edilir. Zincir başı bağımsız olarak saklandığında sonradan karşılaştırma için kullanılabilir.
- **Report Generator** vaka ve delil bilgilerini, gerçek sonuçları, zaman çizelgesi özetini ve teslim zincirini PDF veya DOCX olarak üretir. Kapsam, değerlendirme ve sonuç alanlarına incelemeci görüşü eklenebilir. Raporlar vaka altında saklanır. İndirme sırasında kayıtlı SHA-256 doğrulanır.

Zaman çizelgesi, en son 500 uygun analizden ve en fazla 20.000 olaydan oluşur. Tek CSV aktarımında en fazla 10.000 satır bulunabilir. Raporlar okunabilirliği korumak için bölüm bazında sınırlı bir özet içerir ve seçilen kapsamı belirtir. Teslim zincirinin doğrulanması hukuki geçerlilik veya değiştirilemezlik garantisi vermez.

## Gereksinimler

- Python 3.11 veya üzeri
- Node.js 20.19+ (20.x) veya Node.js 22.12+ ve npm
- React, TypeScript, Vite, Tailwind CSS ve Recharts
- FastAPI, Pydantic, SQLAlchemy, SQLite, Pillow, python-registry, python-evtx, dissect.util, ReportLab ve python-docx

The Sleuth Kit, Pytsk3, ExifTool, YARA, Volatility 3 ve Plaso paneli çalıştırmak için gerekli değildir.

## Çalıştırma

Depo kökünde, backend için bir terminal açın.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements-dev.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --no-access-log
```

**Kali Linux**

Sanal ortam için `python3-venv`, PDF’de Türkçe karakterlerin düzgün yazılması için `fonts-dejavu-core` paketleri gerekir. Node.js sürümünün yukarıdaki koşulu karşıladığını `node --version` ile kontrol edin. Canlı Registry ve Olay Günlüğü yerel Windows gerektirir. Kopyalanmış Windows artefaktları Kali’de de çevrimdışı inceleme için tasarlanmıştır.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements-dev.txt
.venv/bin/python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --no-access-log
```

İkinci terminalde arayüzü başlatın.

```sh
cd frontend
npm ci
npm run dev
```

Panel [127.0.0.1:5173](http://127.0.0.1:5173), API dokümanı [127.0.0.1:8000/docs](http://127.0.0.1:8000/docs) adresindedir. SQLite dosyası varsayılan olarak `data/forensicflow.sqlite3` konumunda oluşturulur. Farklı bir veri dizini için backend'i başlatmadan önce `FORENSICFLOW_DATA_DIR` ortam değişkenini ayarlayın.

Dosya başına varsayılan alım sınırı 1 GiB’dır. Bu sınır `FORENSICFLOW_MAX_UPLOAD_BYTES` ile ayarlanabilir. Edinim ve çalışma kopyaları için kaynak dosya boyutunun yaklaşık iki katı disk alanı gerekir.

## Test ve derleme

```powershell
.\.venv\Scripts\python.exe -m pytest backend
npm --prefix frontend run build
```

Kali Linux'ta aynı Pytest komutu için `.venv/bin/python` yolunu kullanın. API testleri geçici SQLite dosyaları ve oluşturulmuş kayıtlarla çalışır.
İsteğe bağlı motorların entegrasyon testleri, ilgili motor kuruluysa çalışır.

## Aşama 6

SQLite şema sürümü 3, vaka analizlerinin sıralanması ve paneldeki tarih aralığı sorguları için iki indeks ekler. İlk başlatmada mevcut veritabanına uygulanır. Panel yalnızca özet alanlarını okur. Zaman çizelgesinin ilk sayfaları için sadece o sayfaya ulaşmak için gereken sıralı sonuçlar bellekte tutulur. CSV üretimi ve mevcut sayfa sınırları aynı kalır.

**İşlem günlüğü** başarılı girişleri, reddedilen girişleri ve çıkışları UTC zaman damgalarıyla kaydeder. Geçmiş 25’er kayıt halinde görüntülenir. Parolalar ve oturum belirteçleri günlüğe yazılmaz.

Windows ve Kali için test komutları, sentetik performans ölçümleri ve yayın kontrol listesi [doğrulama belgesinde](documentation/quality.md) yer alır.

## Yol haritası

[Mimari ve geliştirme aşamaları](documentation/architecture.md)

## Lisans

Proje için açık kaynak lisansı seçilmedi. Ayrıntılar [LICENSE](LICENSE) dosyasındadır.
