Nexmap
Linux için Nmap masaüstü arayüzü · Nmap sonuçlarını okunabilir hale getirir

Yaratıcı: Stregk

Diller: Türkçe · English
Türkçe
Nexmap, Nmap ile TCP port taraması yapmayı kolaylaştıran bir Linux masaüstü uygulamasıdır. Hedefi ve portları arayüzden seçer, Nmap’i bilgisayarında yerel olarak çalıştırır; sonuçları hem okunabilir bir tabloda hem de Nmap’in ham çıktısı olarak gösterir.
Özellikler
- Koyu temalı masaüstü arayüzü.
- Tek bir IPv4 adresi, IPv6 adresi veya alan adıyla tarama.
- Tek port, virgülle ayrılmış port listesi veya port aralığı seçimi. Örnekler: 22, 22,80,443, 1-1024.
- Tüm TCP portlarını tarama: 1-65535.
- Port alanı boş bırakıldığında en yaygın 1.000 TCP portunu tarama.
- Hızlı kontrol: TCP connect taraması (-sT).
- Servis tanıma: TCP connect taramasına servis ve sürüm tanımasını (-sV) ekler.
- Tarama sırasında ilerleme durumu ve canlı Nmap çıktısı.
- Okunabilir sonuç tablosunda port, durum, servis, sürüm ve ek bilgiler.
- Açık port sayısı ve tarama süresi özeti.
- Ham tarama çıktısını .txt veya Nmap XML biçiminde kaydetme.
- İlk kullanım için örnek giriş ve uygulama içi rehber.
- Gerçek tarama yapmayan, açıkça demo olarak işaretlenmiş örnek sonuç görünümü.
- Linux masaüstüne kısayol oluşturma betiği.
- Tarama verileri bulut hizmetine gönderilmez; dosyalar kullanıcının seçtiği konuma kaydedilir.
Tarama kapsamı
Bu sürüm yalnızca TCP portlarını tarar. UDP taraması, işletim sistemi tanıma, NSE betikleri, güvenlik açığı testi, ağ aralığı taraması ve birden fazla hedef taraması içermez. Yönetici yetkisi istemez; sistemde kurulu Nmap’i çalıştırır.
Gereksinimler
- Linux masaüstü ortamı
- Tk desteği olan Python 3
- Kurulu Nmap
Harici Python paketi gerekmez.
Kurulum
Debian, Ubuntu, Linux Mint veya Kali’de:
sudo apt update
sudo apt install -y python3 python3-tk nmap
Fedora’da:
sudo dnf install python3 python3-tkinter nmap
Arch Linux’ta:
sudo pacman -S python tk nmap
Çalıştırma
Proje klasöründe:
chmod +x launch.sh install-desktop.sh
./launch.sh
Masaüstü kısayolu oluşturmak için:
./install-desktop.sh
Kullanım
1. Hedef alanına tarama iznin olan tek bir IP adresi veya alan adı yaz.
2. Port alanına 22,80,443 gibi portlar gir. Boş bırakırsan en yaygın 1.000 TCP portu taranır.
3. Hızlı kontrol veya Servis tanıma profilini seç.
4. Taramayı başlat düğmesine bas.
5. Sonuçları okunabilir tabloda veya Ham Nmap çıktısı sekmesinde incele.
6. İstersen çıktıyı .txt veya .xml olarak kaydet.
Örnek sonuçları gör düğmesi yalnızca arayüz demosunu açar; gerçek tarama yapmaz.
Sorumlu kullanım
Yalnızca sahibi olduğun veya tarama iznin bulunan sistemleri tara. Geniş port aralıkları daha uzun sürebilir. İnternetteki sistemleri taramadan önce izin al. Nmap’in test hedefi scanme.nmap.org için kullanım kurallarını incele.
English
Nexmap is a Linux desktop application that makes TCP port scanning with Nmap easier. Choose a target and ports in the interface; Nexmap runs the locally installed Nmap program and displays the results as both a readable table and Nmap’s raw output.

The current application interface is in Turkish.
Features
- Dark desktop interface.
- Scans one IPv4 address, IPv6 address, or hostname at a time.
- Port selection supports single ports, comma-separated lists, and ranges, such as 22, 22,80,443, and 1-1024.
- Scan every TCP port with 1-65535.
- Scans Nmap’s 1,000 most common TCP ports when the port field is left blank.
- Quick Check: TCP connect scan (-sT).
- Service Detection: Adds service and version detection (-sV).
- Shows scan progress and live Nmap output.
- Readable table with port, state, service, version, and extra information.
- Summary of open ports and elapsed time.
- Saves raw output as .txt or Nmap XML.
- Built-in guide and example input.
- Clearly marked demo results that do not perform a real scan.
- Script to create a Linux desktop shortcut.
- Scan data is not sent to a cloud service; files are saved where the user chooses.
Scan scope
This version scans TCP ports only. It does not include UDP scanning, OS detection, NSE scripts, vulnerability testing, network-range scans, or multi-target scans. Nexmap does not request administrator privileges; it runs Nmap installed on the system.
Requirements
- Linux desktop environment
- Python 3 with Tk support
- Nmap installed
No additional Python packages are required.
Install
On Debian, Ubuntu, Linux Mint, or Kali:
sudo apt update
sudo apt install -y python3 python3-tk nmap
On Fedora:
sudo dnf install python3 python3-tkinter nmap
On Arch Linux:
sudo pacman -S python tk nmap
Run
From the project directory:
chmod +x launch.sh install-desktop.sh
./launch.sh
To create a desktop shortcut:
./install-desktop.sh
How to use
1. Enter one IP address or hostname that you are authorized to scan.
2. Enter ports such as 22,80,443. Leave the field blank to scan the 1,000 most common TCP ports.
3. Select Hızlı kontrol (Quick Check) or Servis tanıma (Service Detection).
4. Click Taramayı başlat (Start Scan).
5. Review the readable table or the Ham Nmap çıktısı (Raw Nmap Output) tab.
6. Save the output as .txt or .xml if needed.
Örnek sonuçları gör (View Example Results) displays demo data only; it does not run a scan.
Responsible use
Only scan systems you own or are authorized to assess. Wider port ranges take longer. Obtain permission before scanning systems on the Internet. Read the usage rules for Nmap’s test host, scanme.nmap.org.
