# FORENSICFLOW mimarisi

Tarayıcıdaki React ve TypeScript arayüzü, Vite üzerinden aynı kökenli `/api` istekleri gönderir. Vite istekleri yerel FastAPI sunucusuna iletir. FastAPI, Pydantic ile girdileri ve yanıtları doğrular. SQLAlchemy, SQLite veritabanına erişir. Uygulama başlangıcında veri dizini ve şema oluşturulur.

| Katman | Sorumluluk |
| --- | --- |
| `backend/app/api/` | HTTP uç noktaları ve veritabanı oturumu |
| `backend/app/schemas/` | Pydantic yanıt modelleri |
| `backend/app/services/` | Panel toplulaştırmaları ve araç tespiti |
| `backend/app/models/` ve `database/` | Vaka, delil, analiz ve faaliyet tabloları, yabancı anahtarlar ve bağlantı yönetimi |
| `frontend/src/` | Navigasyon, panel, grafikler ve API istemcisi |

Panel çizelgesi tamamlanma zamanına göre UTC günlerine ayrılır. Bekleyen analizler yalnızca `pending` durumundaki kayıtları kapsar. Delil bütünlüğü kartı dört durumu ayrı ayrı gösterir. Son listeler en fazla beş kayıt içerir. Boş veritabanı kayıt olmadan açılır.

API ve arayüz geliştirme sunucuları loopback adresinde dinler. Vaka değişiklikleri, başarılı delil edinimleri ve analiz sonuçları SQLite faaliyet kayıtlarına yazılır. Kaynak yolları ve analiz içeriği faaliyet kayıtlarına eklenmez.

Delil ediniminde sunucu baytları akış halinde alır, aynı akıştan SHA-256 ve MD5 çıkarır ve benzersiz kimlikle iki ayrı dosyayı oluşturur. Salt okunur edinim kopyaları veri dizinindeki `evidence/acquired` klasöründe, analiz kopyaları `evidence/working` klasöründedir. Kaynak yolu yalnızca provenans alanında saklanır. Okuma için sunucu tarafından üretilen kimlik kullanılır. Yarım kalan edinimlerde oluşturulan dosyalar temizlenir. İşletim sisteminin zorla durdurduğu bir işlem, kayıtla ilişkilendirilmemiş dosya bırakabilir.

Şema sürümü SQLite `user_version` ile izlenir. İlk başlatmada Aşama 1 tabloları korunur ve kaynak metadata tablosu eklenir. Dosya incelemesi imza ve metin örneklerini sınırlı boyutta okur ve görsel metadata için Pillow kullanır. Dosya içeriklerini çalıştıran bir yol yoktur.

Aşama 3 ayrıştırıcıları ayrı bir süreçte ve zaman sınırıyla çalışır. Her çevrimdışı analiz, delilin çalışma kopyasını SHA-256 ile doğrulayıp geçici dizine kopyalar. Tarayıcı veritabanı ve varsa eşleşen WAL yalnızca bu geçici dizinden açılır. Firefox ve Chromium zamanları kendi formatlarından UTC’ye dönüştürülür. Başlatıcılar Vite üretim derlemesini FastAPI üzerinden loopback adresinde sunar.

Aşama 4 aynı doğrulama ve ayrıştırıcı süreçlerini kullanır. Disk geometrisi ve dosya sistemi kayıtları pytsk3 üzerinden okunur. E01 kapsayıcısı bir disk akışı olarak açılır. Volatility CLI yalnızca tanımlı Windows eklenti listesiyle ve çevrimdışı başlatılır. YARA kural kaynakları ayrı ad alanlarında derlenir. Sonuçlar mevcut analiz tablosuna kaydedilir ve satırların kaynak delil kimlikleri korunur. [The Sleuth Kit dosya listeleme](https://www.sleuthkit.org/sleuthkit/man/fls.html), [Dissect EWF okuyucusu](https://docs.dissect.tools/en/stable/api/dissect/evidence/ewf/index.html), [Volatility CLI](https://volatility3.readthedocs.io/en/v2.28.0/vol-cli.html), [YARA Python API](https://yara.readthedocs.io/en/stable/yarapython.html)

Aşama 5, şema sürümü 2 ile teslim zinciri ve vaka raporu tablolarını ekler. Zincir özeti, önceki özeti, bildirilen operatörü, işlemi, sonucu ve ilgili SHA-256 alanlarını içeren kanonik JSON üzerinden hesaplanır. SQLite tetikleyicileri kayıt güncellemesini, silmeyi ve aynı sıra konumunda kayıt değiştirmeyi engeller. Analiz sonuçları ve otomatik zincir girdileri aynı veritabanı işlemi içinde yazılır. Manuel eklemeler yazma kilidini zincir başı okunmadan alır.

Vaka zaman çizelgesi mevcut analizleri ve kaynak dosya metadatasını salt okunur olarak dönüştürür. UTC zamanı ve kaynak zaman bilgisi ayrı alanlardır. PDF ve DOCX aynı vaka anlık görüntüsünden üretilir. Rapor içeriği, dosya boyutu ve SHA-256 ile birlikte SQLite içinde saklanır. Raporlar ve vaka kayıtları aynı veritabanı yedeğine dahildir.

Aşama 6, şema sürümü 3 ile analizlerin vaka ve tamamlanma tarihine göre sorgulanması için bileşik indeksler ekler. Zaman çizelgesi, kaynak ve olay türü seçeneklerini ve toplam sonucu tek geçişte hesaplar. İlk sayfalar için yalnızca sıralı üst kümeyi bellekte tutar. Panel sorgusu analiz sonuçlarının JSON içeriğini okumadan özet alanlarını getirir.

Giriş, tek bir yerel yönetici hesabı ve sunucu belleğinde tutulan süreli oturumlar kullanır. Tarayıcıya rastgele oturum belirteci `HttpOnly` çereziyle verilir. Vaka ve delil API’leri geçerli oturum gerektirir. Tarayıcı kaynak başlığı gönderen yazma isteklerinde kaynak, hedef sunucuyla eşleşmelidir. Giriş öncesi rehberin görüntüleri uygulama varlıkları olarak sunulur ve örnek çalışma alanından alınır.

Artefakt biçimlerinin uygulama referansları [Windows Shell Link biçimi](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/16cb4ca1-9339-4d0c-a68d-bf1d6cc0f943), [Prefetch biçimi](https://github.com/libyal/libscca/blob/main/documentation/Windows%20Prefetch%20File%20%28PF%29%20format.asciidoc), [Windows cihaz özellikleri](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/shared/devpkey.h), [Chromium geçmiş kaynağı](https://chromium.googlesource.com/chromium/src/+/HEAD/components/history/core/browser/) ve [Firefox Places kaynağı](https://github.com/mozilla/gecko-dev/tree/master/toolkit/components/places) içinde yer alır.

## Geliştirme sırası

1. Yerel çalışma alanı, SQLite modeli, panel, sistem durumu ve otomatik doğrulama.
2. Vaka yönetimi, delil alma ve çalışma kopyası, hash doğrulama ve dosya inceleme.
3. Windows, USB ve tarayıcı artefaktları.
4. Disk imajı, bellek inceleme ve YARA.
5. Zaman çizelgesi, delil teslim zinciri ve raporlar.
6. Performans, kapsamlı Windows ve Kali doğrulaması, GitHub hazırlığı.

Her aşama geçici dosyalarla doğrulanır ve eksik modüller arayüzde durumlarını belirtir.
