# Nexmap

Nexmap, Nmap ile tarama yapıp sonuçları iki biçimde gösteren hafif bir Linux masaüstü arayüzüdür:

- Port, durum, servis, sürüm ve ek bilgileri içeren okunabilir tablo
- Metin veya XML olarak kaydedilebilen Nmap ham çıktısı

Uygulama Python'ın yerleşik Tk arayüzünü kullanır ve ek Python paketi gerektirmez. Nmap'i bilgisayarınızda kurulu olan sürüm üzerinden çalıştırır.

## Gereksinimler

- Linux masaüstü ortamı
- Tk desteği olan Python 3
- Nmap

Gerekli paketleri kullandığınız Linux dağıtımının paket yöneticisiyle yükleyin:

```bash
# Debian / Ubuntu / Linux Mint
sudo apt install python3 python3-tk nmap

# Fedora
sudo dnf install python3 python3-tkinter nmap

# Arch Linux
sudo pacman -S python tk nmap
```

Nmap'in [resmî indirme ve kurulum kılavuzu](https://nmap.org/download.html).

## Çalıştırma

Nexmap klasöründe şu komutları çalıştırın:

```bash
chmod +x launch.sh install-desktop.sh
./launch.sh
```

Uygulamayı `python3 app.py` komutuyla da açabilirsiniz. Nmap kurulu değilse Nexmap bir kurulum uyarısı gösterir.

Masaüstü kısayolu oluşturmak için uygulama klasöründe şu komutu çalıştırın:

```bash
./install-desktop.sh
```

Masaüstü ortamınız güvenlik nedeniyle ilk açılışta onay isterse Nexmap simgesine sağ tıklayıp **Başlatmaya izin ver** seçeneğini seçin.

## Uygulamayı kullanma

1. Nexmap açılınca **Örnek bilgileri doldur** düğmesine basabilir veya kendi hedefini girebilirsin. `192.168.1.1` çoğu ev ağında modem/router adresi olabilir; kendi ağındaki doğru IP adresini kullan.
2. İstersen port alanına `22,80,443` ya da `1-1024` yaz. Boş bırakırsan en yaygın 1.000 TCP portu taranır.
3. **Hızlı kontrol** temel port durumlarını bulur. **Servis tanıma**, servis adı ve sürümünü de araştırır. Ayrıntı sağlar ama daha uzun sürebilir.
4. **Taramayı başlat** düğmesine bas. Tarama sürerken ilerleme çubuğu ve Nmap'in ham çıktısı görünür.
5. **Okunabilir sonuç** sekmesindeki tabloda port durumunu, servis adını ve sürüm bilgisini incele. **Ham Nmap çıktısı** sekmesinde Nmap'in kendi raporunu gör.
6. Ham çıktı sekmesindeki **Çıktıyı kaydet** düğmesiyle sonucu `.txt` ya da `.xml` olarak sakla.

Arayüzü tarama yapmadan görmek için **Örnek sonuçları gör** düğmesine bas. Bu, yalnızca tasarımı tanıtan sahte örnek veridir; tarama yapmaz ve kaydedilemez. Üstteki **Nasıl kullanılır?** düğmesi aynı akışı uygulama içinde adım adım açıklar.

## Tarama seçenekleri

- **Hedef:** Tek bir IPv4 adresi, IPv6 adresi veya alan adı girin.
- **Portlar:** Virgülle ayrılmış portlar ya da aralıklar girin. Örnek: `22,80,443` veya `1-1024`. Boş bırakırsanız en yaygın 1.000 TCP portu taranır.
- **Hızlı kontrol:** TCP connect taraması (`-sT`) yapar.
- **Servis tanıma:** TCP connect taraması ve servis/sürüm tanıması (`-sT -sV`) yapar.
- **Zamanlama:** `-T4` seçeneğini kullanır.

Nexmap yükseltilmiş yönetici yetkisi istemez ve ham paket kullanan SYN taraması yapmaz. Yalnızca sahibi olduğun veya tarama iznin bulunan sistemleri tara. Ağ taramaları izleme sistemlerini tetikleyebilir veya hassas hizmetleri etkileyebilir; hedefleri ve port aralıklarını buna göre seç.

Nexmap, Linux dağıtımınızla gelen Nmap programını çalıştırır. Nmap kaynak kodu bu depoya dahil değildir.
