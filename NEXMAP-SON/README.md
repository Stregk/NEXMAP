# NEXMAPv2-super

**Nexmap v2 · Linux için Nmap masaüstü arayüzü · Portları tara, servis kayıtlarını keşfet**

**Yaratıcı / Creator:** Stregk

[Türkçe](#türkçe) · [English](#english)

---

## Türkçe

Nexmap, Nmap ile TCP port taraması yapmayı kolaylaştıran Linux masaüstü uygulamasıdır. Hedefi ve portları arayüzden seçer, Nmap'i bilgisayarında yerel olarak çalıştırır; sonuçları hem okunabilir bir tabloda hem de Nmap'in ham çıktısı olarak gösterir.

### Özellikler

- **Koyu temalı, kaydırılabilir masaüstü arayüzü:** Tarama ayarlarını ve sonuçları tek pencerede sunar; ana sayfa dikey kaydırılır.
- **Nexmap logosu:** Uygulama başlığında ve pencere simgesinde proje logosunu gösterir.
- **65 dil seçeneği:** Türkçe ve İngilizceye ek olarak 63 yerleşik dil seçeneği çevrimdışı kullanılabilir. Ana tarama/katalog kontrolleri seçilen dile çevrilir; henüz çevrilmemiş ayrıntılı metinler İngilizce yedek metinle gösterilir. Dil Merkezi'nden ek JSON çevirileri de içe aktarılabilir.
- **Hedef doğrulama:** IPv4/IPv6, alan adı, CIDR ağı ve virgül/boşlukla ayrılmış hedef listelerini kabul eder (en çok 256 hedef girdisi).
- **Port seçimi:** Tek portlar, virgülle ayrılmış listeler ve aralıklar desteklenir. Örnekler: `22`, `22,80,443`, `1-1024` veya tüm TCP portları için `1-65535`.
- **Varsayılan tarama:** Port alanı boş bırakılırsa Nmap'in en yaygın 1.000 TCP portu taranır.
- **Zenmap tarzı hazır profiller:** Regular, Quick, Quick plus, Intense, Intense + UDP, Intense tüm TCP portları ve Ping scan. Profilin oluşturduğu Nmap komutu taramadan önce görünür.
- **Kişisel tarama profilleri:** Geçerli profil ayarlarını isim vererek bilgisayara kaydet ve sonraki açılışlarda yeniden kullan.
- **Taramayı durdur:** Çalışan Nmap sürecini arayüzden durdur.
- **Altı zamanlama seviyesi:** Paranoid (`-T0`), Sneaky (`-T1`), Polite (`-T2`), Normal (`-T3`), Aggressive (`-T4`) ve Insane (`-T5`). Varsayılan, önceki davranışla uyumlu olarak `-T4`'tür.
- **NSE betik motoru:** Varsayılan, safe, discovery ve vuln kategorileri; ayrıca Nmap betik adlarını girerek özelleştirme. NSE seçilince uygun profillerde servis tanıma (`-sV`) eklenir; zafiyet betikleri ek problar göndermeden önce onay ister.
- **NSE çıktı sekmesi:** Host ve port düzeyindeki Nmap betik çıktıları ayrı sekmede listelenir. Çıktı olmaması, hostun güvenli olduğunu kanıtlamaz; scriptler o servis/port için uygulanabilir olmayabilir.
- **Port/betik sonuçlarının farkı:** Port tablosu port durumunu gösterir; NSE sekmesi betik çıktısını gösterir. Bir vuln betiği açık portları değiştirmez ve Nmap birçok betikten yalnızca anlamlı bir sonuç varsa çıktı alır. Dolayısıyla aynı port tablosu normaldir; script çıktısı da boş olabilir.
- **Paket izleme:** `--packet-trace` seçeneği gönderilen/alınan paket izlerini ham Nmap çıktısına ekler.
- **Ek Nmap seçenekleri:** İleri kullanıcılar Nmap bayraklarını `shlex` ile ayrıştırılan ayrı alana ekleyebilir; kabuk çalıştırılmaz. Nexmap'in hedef ve XML/çıktı dosyası seçenekleri bu alandan değiştirilemez.
- **Yol keşfi:** İsteğe bağlı `--traceroute`; sonuçta Nmap XML'inin raporladığı hop bilgileri host ayrıntılarında görünür.
- **Host ayrıntısı:** İsteğe bağlı `-O` ile Nmap'in raporlayabildiği işletim sistemi ve TCP/IP dizi bilgileri. MAC üreticisi/adresi ve uptime ancak Nmap XML çıktısında mevcutsa gösterilir; `-O` ek yetki ve etkin problar gerektirebilir.
- **Komut önizlemesi ve geçmişi:** Güvenli biçimde oluşturulan Nmap komutunu gör, son tarama ayarlarını oturum içinde hatırla ve geri yükle; önceki hedefler için otomatik tamamlama sunar. Serbest kabuk komutu çalıştırmaz.
- **Tarama birleştirme:** Farklı taramalardaki host ve portlar oturum envanterinde birleştirilir.
- **Topoloji görünümü:** Envanter hostlarını gruplandır, CIDR alt ağ filtresi uygula ve fisheye odağı/zoom'u ayarla. Alt ağlar IP öneklerinden tahmin edilir; çizgiler gerçek ağ yollarını göstermez.
- **Canlı ham çıktı:** Tarama devam ederken Nmap'in terminal çıktısı arayüzde gösterilir.
- **Host görünümü ve sonuç arama:** XML'den gelen host durumunu, açık portları, MAC/üreticiyi, uptime ve OS tahminini ayrı sekmede gösterir; port/servis tablosunda metin araması sunar.
- **Okunabilir sonuç tablosu:** Port/protokol, durum, servis, sürüm ve ek bilgileri listeler; açık port sayısını ve geçen süreyi özetler.
- **Port amacı sütunu:** Taramada bulunan portun yaygın kullanımını gösterir. Nmap servis tanıdıysa bildirir; port numarasının çalışan servisi tek başına kanıtlamadığını hatırlatır.
- **Tam TCP port kataloğu:** 0–65.535 arasındaki 65.536 portun tamamını tek, dikey kaydırılabilir listede gösterir. Her satırda servis/atama, IANA açıklaması ve kullanım notu bulunur; arama port numarası, servis adı ve açıklamaya göre filtreler. Kayıtlı port numarası çalışan servisi kanıtlamaz.
- **Kayıt ve açıklama:** Katalog IANA hizmet adını ve resmî açıklamayı gösterir. Sık kullanılan portlara Türkçe/İngilizce kullanım açıklamaları eklenmiştir. IANA'da kayıtlı olmayan portlar özel/atanmamış olarak açıklanır.
- **Dosyaya kaydetme:** Ham sonucu `.txt` veya Nmap XML biçiminde kaydedebilir.
- **XML aktarımı:** Nmap'in yapılandırılmış XML çıktısını diğer analiz araçlarına aktarılmak üzere kaydeder.
- **XML taramalarını açma ve arşivleme:** Nmap XML dosyalarını içe aktar; yeni taramaları yerel kullanıcı arşivine kaydet ve daha sonra aç. Arşiv `~/.config/nexmap/scans/` altındadır.
- **Tarama karşılaştırma:** İki Nmap XML dosyasındaki host, port durumu ve servis/sürüm satırlarının farklarını gösterir.
- **Uygulama içi rehber:** İlk taramayı anlatan kısa adımlar ve örnek giriş düğmesi bulunur.
- **Örnek sonuç görünümü:** Arayüzü tarama yapmadan incelemek için örnek tablo gösterir. Örnek veriler sahtedir, gerçek tarama değildir ve dışa aktarılamaz.
- **Masaüstü kısayolu:** İsteğe bağlı kurulum betiği Linux masaüstünde Nexmap başlatıcısı oluşturur.
- **Yerel çalışma:** Nexmap tarama verilerini bir bulut hizmetine göndermez. Sonuç dosyaları yalnızca kullanıcının seçtiği konuma kaydedilir.

Port kataloğu, 30 Kasım 2026 tarihli IANA Service Name and Port Number Registry verisini kullanır. IANA'ya göre port kaydı, ilgili hizmetin o portta gerçekten çalıştığını garanti etmez. Kaynak: <https://www.iana.org/assignments/service-names-port-numbers>
Kayıt verisinin kaynağı ve kullanım bilgisi için `assets/NOTICE.md` dosyasına bak.

Nexmap, Zenmap'in tüm işlevlerini birebir uyguladığını iddia etmez; Zenmap'in GUI yaklaşımından esinlenir. Hazır kontroller ve ek seçenek alanı Nmap özelliklerinin çoğunu erişilebilir kılar; her Nmap seçeneği için yerleşik form alanı yoktur. Tarama karşılaştırması XML içindeki temel host/port/servis bilgilerini karşılaştırır; Ndiff'in tüm rapor biçimlerinin yerine geçmez.

Zenmap iş akışlarının dayanağı olan resmî GUI kılavuzu: <https://nmap.org/book/zenmap.html>

### Tarama kapsamı

Arayüz bir taramada 256'ya kadar host/CIDR hedefi alabilir. Hazır Intense + UDP profili UDP taraması da çalıştırır; diğer profiller TCP kullanır. NSE zafiyet betikleri isteğe bağlıdır. `-O` işletim sistemi/TCP-IP analiz seçeneğidir ve raw-socket yetkisi gerekebilir. Topoloji gruplaması IP alt ağlarından yaklaşık çıkarılır; gerçek bağlantı çizgileri veya Zenmap'in tam hop halkalı haritası değildir. `--traceroute` hop bilgisi Nmap sağladığında host ayrıntısında gösterilir.

### Çoklu dil ve Dil Merkezi

Türkçe ve English ile birlikte toplam 65 dil seçeneği uygulama dosyalarıyla gelir ve internet olmadan seçilebilir. 63 ek yerleşik pakette ana tarama ve katalog kontrolleri çevrilidir; çevrilmemiş ayrıntılı metinler İngilizce yedek metin kullanır. **Araçlar → Dil Merkezi…** penceresinde dilleri etkinleştirebilir, yerel JSON çeviri dosyası içe aktarabilir veya isteğe bağlı gerçek HTTPS kataloğu tanımlayabilirsin. Ek paketler `~/.config/nexmap/languages/` altında saklanır.

Katalog JSON'u `languages` dizisi içerir. `url` değerleri HTTPS paket adresi olmalıdır:

```json
{
  "languages": [
    {"name": "Español", "code": "es", "url": "https://example.org/es.json"}
  ]
}
```

Dil paketinin biçimi:

```json
{
  "name": "Español",
  "code": "es",
  "translations": {
    "Yeni tarama": "Nuevo escaneo",
    "TARAMA SONUÇLARI": "RESULTADOS DEL ESCANEO"
  }
}
```

Çeviri anahtarları uygulamadaki Türkçe arayüz metinleridir. Paket en fazla 1 MB ve 5.000 metin girdisi olabilir. Kataloğu Dil Merkezi'ndeki **Katalog adresi…** düğmesiyle ayarlayabilirsin. Sadece güvendiğin çeviri kaynağından paket indir; eksik anahtarlar Türkçe kalır. Bu özellik dünyadaki tüm dillerin hazır bulunduğu anlamına gelmez; yalnızca kurulu veya katalogda gerçekten sunulan dilleri listeler. Nmap/IANA kaynak açıklamaları kendi kaynak dillerinde gösterilir.

### Gereksinimler

- Linux masaüstü ortamı
- Python 3 ve Tk desteği
- Sisteme kurulu Nmap

Uygulama harici Python paketi gerektirmez; Python standart kütüphanesini kullanır.

#### Paket kurulumu

```bash
# Debian / Ubuntu / Linux Mint / Kali
sudo apt update
sudo apt install -y python3 python3-tk nmap

# Fedora
sudo dnf install python3 python3-tkinter nmap

# Arch Linux
sudo pacman -S python tk nmap
```

Nmap'in resmî indirme ve kurulum yönergeleri: <https://nmap.org/download.html>
Nmap NSE kullanım bilgisi: <https://nmap.org/book/nse-usage.html>

### Kurulum ve çalıştırma

Depoyu klonla veya ZIP paketini çıkar; proje klasöründe:

```bash
chmod +x launch.sh install-desktop.sh
./launch.sh
```

Masaüstü kısayolu oluşturmak istersen:

```bash
./install-desktop.sh
```

Bazı Linux masaüstleri ilk açılışta kısayola sağ tıklayıp **Başlatmaya izin ver** seçeneğini seçmeni isteyebilir.

### Nexmap'ı kullanma

1. **Hedef** alanına tarama iznin olan IP/alan adı/CIDR yaz; birden çok hedefi virgülle ayır.
2. **Portlar** alanına örneğin `22,80,443` gir. İlk deneme için bu, 65.535 portun tamamından daha hızlıdır. Alanı boş bırakırsan en yaygın 1.000 TCP portu taranır.
3. Regular, Quick, Intense veya başka bir profili seç; gerekirse zamanlama, NSE, paket izleme, host ayrıntısı ya da traceroute ayarlarını değiştir.
4. **Taramayı başlat** düğmesine bas. Zafiyet betiği ve `-O` seçimi ek onay ister.
5. Aranabilir port tablosunu ve Host detayları sekmesini incele; **Birleştirilmiş envanter / topoloji** oturumdaki taramaları bir araya getirir.
6. Ham Nmap çıktısını `.txt` veya XML olarak kaydet.

Arayüzü tarama yapmadan görmek için **Örnek sonuçları gör** düğmesine bas. Bu görünüm test sonucu değildir.

### Sorumlu kullanım

Yalnızca sahibi olduğun veya tarama iznin olan sistemleri hedefle. Geniş port aralıkları daha uzun sürer; `-sV` servislere ek sorgular gönderir. İnternetteki bir hedefi taramadan önce sahibinden izin al. Nmap'in test için sunduğu `scanme.nmap.org` hedefinin kullanım kurallarını oku: <https://nmap.org/book/legal-issues.html>

### Proje dosyaları

| Dosya | Açıklama |
| --- | --- |
| `app.py` | Nexmap masaüstü uygulaması |
| `launch.sh` | Gerekli bileşenleri kontrol edip uygulamayı açar |
| `install-desktop.sh` | Masaüstü kısayolu oluşturur |
| `assets/nexmap-logo.png` | Uygulama logosu |
| `assets/iana-service-port-registry.csv` | Port kataloğunda kullanılan IANA kayıt verisi |
| `assets/NOTICE.md` | IANA veri kaynağı ve lisans notu |
| `languages/builtin-languages.json` | 63 ek çevrimdışı dil için temel arayüz çevirileri |
| `languages/README.md` | Ek çeviri paketleri hazırlama yönergesi |
| `languages/translation-template.json` | İndirilebilir dil paketi için JSON şablonu |
| `README.md` | Türkçe ve İngilizce proje rehberi |
| `.gitignore` | Python geçici dosyalarını Git dışında tutar |

### Yaratıcı

**Stregk**

---

## English

Nexmap is a Linux desktop application that makes TCP port scanning with Nmap easier. Choose a target and ports in the interface; Nexmap runs the locally installed Nmap program and presents its results both as a readable table and as Nmap's raw output.

The application includes built-in Turkish and English plus optional downloadable community translation packs.

### Features

- **Dark, scrollable desktop interface:** Scan settings and results in one window; scroll vertically through the home page.
- **Nexmap logo:** Displays the project logo in the header and window icon.
- **65-language selector:** Turkish and English plus 63 bundled language choices work offline. Main scan and port-catalog controls are localized; untranslated detail text falls back to English. Extra community JSON packs can be imported in Language Center.
- **Target validation:** Accepts IPv4/IPv6 addresses, hostnames, CIDR networks, and comma/space-separated targets (up to 256 entries).
- **Port selection:** Supports single ports, comma-separated lists, and ranges. Examples: `22`, `22,80,443`, `1-1024`, or `1-65535` for every TCP port.
- **Default scan:** When the port field is blank, scans Nmap's 1,000 most common TCP ports.
- **Zenmap-inspired profiles:** Regular, Quick, Quick plus, Intense, Intense plus UDP, Intense all TCP ports, and Ping scan. The generated Nmap command is shown before scanning.
- **Custom profiles:** Save a named set of scan settings locally and reuse it later.
- **Cancel scan:** Stop the active Nmap process from the interface.
- **Six timing levels:** Paranoid (`-T0`), Sneaky (`-T1`), Polite (`-T2`), Normal (`-T3`), Aggressive (`-T4`), and Insane (`-T5`). The default remains `-T4` for compatibility with the previous version.
- **NSE script engine:** Default, safe, discovery, and vuln categories, plus custom Nmap script names. Selecting NSE adds service detection (`-sV`) when the selected profile does not already include it; vulnerability scripts require confirmation.
- **NSE output tab:** Displays host-level and port-level script output separately. No output does not prove the host is safe; scripts may not apply to a particular service or port.
- **Port/script result distinction:** The port table reports port states; the NSE tab reports script output. Vulnerability scripts do not change port states, and many Nmap scripts only print when they have a meaningful result. The same port table with no script output can be normal.
- **Packet trace:** `--packet-trace` adds sent/received packet traces to raw Nmap output.
- **Extra Nmap options:** Advanced users can add Nmap flags in a separate `shlex`-parsed field; no shell is executed. Nexmap retains control of targets and XML/output-file options.
- **Traceroute:** Optional `--traceroute`; hops reported in Nmap XML appear in host details.
- **Host details:** Optional `-O` for OS and TCP/IP sequence information when Nmap can report it. MAC/vendor and uptime appear only if present in Nmap XML; `-O` may need elevated raw-socket privileges.
- **Command preview and history:** Review the safely constructed Nmap command, restore recent settings within the current session, and autocomplete previous targets. It does not execute arbitrary shell commands.
- **Scan aggregation:** Merges hosts and ports from separate scans into the session inventory.
- **Topology view:** Group inventory hosts, filter by CIDR subnet, and adjust fisheye focus/zoom. Subnets are inferred from IP prefixes; lines do not represent real network routes.
- **Live raw output:** Displays Nmap's terminal output while the scan runs.
- **Host view and search:** Shows XML-reported host state, open ports, MAC/vendor, uptime, and OS estimate in a separate tab; search the port/service result table.
- **Readable results table:** Lists port/protocol, state, service, version, and extra information; summarizes open-port count and elapsed time.
- **Port purpose column:** Shows common usage for ports found in scans and any service identified by Nmap; a port number alone does not prove which service is running.
- **Complete TCP port catalog:** Shows every TCP number from 0 to 65,535 (65,536 entries) in one vertically scrollable list. Each row includes its service/assignment, IANA description, and usage note; search filters by number, service, and description. An assignment does not prove a service is running.
- **Assignments and descriptions:** Displays IANA service names and official descriptions. Common ports have Turkish and English usage notes. Unassigned ports are labeled as custom/unassigned instead of receiving invented services.
- **Save results:** Export raw output as `.txt` or Nmap XML.
- **XML integration:** Save Nmap's structured XML output for use with other analysis tools.
- **Open and archive scans:** Import Nmap XML files; new scans are archived locally under `~/.config/nexmap/scans/` and can be reopened later.
- **Compare scans:** Compare host, port-state, service, and version entries from two Nmap XML files.
- **Built-in guide:** Includes quick steps and a button that fills in example inputs.
- **Example results view:** Shows a sample table without scanning. The sample data is fictional, is not a real scan, and cannot be exported.
- **Desktop shortcut:** An optional install script creates a Nexmap launcher on the Linux desktop.
- **Local operation:** Nexmap does not send scan data to a cloud service. Result files are saved only to the location chosen by the user.

The catalog uses the IANA Service Name and Port Number Registry snapshot dated November 30, 2026. IANA notes that a registered port does not prove that the assigned service is actually running there. Source: <https://www.iana.org/assignments/service-names-port-numbers>
See `assets/NOTICE.md` for the source and data licensing information.

Nexmap does not claim to reproduce every Zenmap feature. It follows Zenmap's GUI approach. Presets and the advanced options field expose many Nmap capabilities, but not every option has a dedicated form control. Scan comparison covers core host/port/service information and is not a full replacement for every Ndiff report mode.

Official Zenmap GUI guide: <https://nmap.org/book/zenmap.html>

### Scan scope

The interface accepts up to 256 host/CIDR targets per scan. The Intense plus UDP profile scans UDP; other profiles use TCP. NSE vulnerability scripts are optional. `-O` can request OS/TCP-IP analysis and may require raw-socket privileges. Topology grouping is inferred from IP subnets; it is not a true network map or Zenmap's full hop-ring visualization. Nmap-reported traceroute hops appear in host details.

### Languages and the Language Center

Nexmap includes Turkish, English, and 63 additional language choices that can be selected offline. The main scan and catalog controls are translated in these built-in packs; detailed strings without a translation use English fallback text. Open **Tools → Language center…** to select a language or import a trusted JSON translation file. An optional real HTTPS catalog can be configured for additional community packs.

The catalog JSON contains a `languages` array; each package URL must use HTTPS:

```json
{
  "languages": [
    {"name": "Español", "code": "es", "url": "https://example.org/es.json"}
  ]
}
```

Pack format:

```json
{
  "name": "Español",
  "code": "es",
  "translations": {
    "Yeni tarama": "Nuevo escaneo",
    "TARAMA SONUÇLARI": "RESULTADOS DEL ESCANEO"
  }
}
```

Translation keys are the original Turkish interface strings. Packs are limited to 1 MB and 5,000 entries. Configure the catalog with the Language Center's **Catalog address…** button. Download only from a source you trust; missing keys in community packs fall back to Turkish. Nmap/IANA source descriptions remain in their source language.

### Requirements

- Linux desktop environment
- Python 3 with Tk support
- Nmap installed on the system

No third-party Python packages are required; Nexmap uses the Python standard library.

#### Install packages

```bash
# Debian / Ubuntu / Linux Mint / Kali
sudo apt update
sudo apt install -y python3 python3-tk nmap

# Fedora
sudo dnf install python3 python3-tkinter nmap

# Arch Linux
sudo pacman -S python tk nmap
```

Official Nmap downloads and installation instructions: <https://nmap.org/download.html>
Nmap NSE usage: <https://nmap.org/book/nse-usage.html>

### Install and run

Clone the repository or extract the ZIP archive, then run this from the project directory:

```bash
chmod +x launch.sh install-desktop.sh
./launch.sh
```

To create a desktop shortcut:

```bash
./install-desktop.sh
```

Some Linux desktop environments may require right-clicking the launcher and selecting **Allow Launching** the first time.

### How to use Nexmap

1. Enter authorized IP/hostname/CIDR targets; separate multiple entries with commas.
2. Enter ports such as `22,80,443`. This is faster than scanning all 65,535 ports. Leave the field blank to scan the 1,000 most common TCP ports.
3. Select Regular, Quick, Intense, or another profile; adjust timing, NSE, packet trace, host details, or traceroute if needed.
4. Click **Taramayı başlat** (Start Scan). NSE vulnerability scripts and `-O` require extra confirmation.
5. Review the results. **Birleştirilmiş envanter / topoloji** combines scans from this session; **Komut geçmişi** restores previous settings.
6. Save raw output as `.txt` or XML.

Click **Örnek sonuçları gör** (View Example Results) to preview the interface without scanning. The sample is not scan output.

### Responsible use

Only scan systems you own or are authorized to assess. Wider port ranges take longer; `-sV` sends additional probes to services. Obtain permission before scanning a system on the Internet. Read the usage rules for Nmap's test host, `scanme.nmap.org`: <https://nmap.org/book/legal-issues.html>

### Project files

| File | Description |
| --- | --- |
| `app.py` | Nexmap desktop application |
| `launch.sh` | Checks requirements and starts the app |
| `install-desktop.sh` | Creates a desktop shortcut |
| `assets/nexmap-logo.png` | Application logo |
| `assets/iana-service-port-registry.csv` | IANA data used by the port catalog |
| `assets/NOTICE.md` | IANA data source and licensing note |
| `README.md` | Project guide in Turkish and English |
| `.gitignore` | Keeps Python temporary files out of Git |

### Creator

**Stregk**
