#!/usr/bin/env python3
"""Nexmap: a small Linux desktop interface for Nmap."""

from __future__ import annotations

import ipaddress
import csv
import difflib
import json
import os
import queue
import re
import shutil
import shlex
import subprocess
import tempfile
import threading
import tkinter as tk
import xml.etree.ElementTree as ET
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk


BG = "#0b1020"
PANEL = "#111a2e"
PANEL_2 = "#17233b"
TEXT = "#e6edf7"
MUTED = "#93a4bd"
ACCENT = "#61e6c1"
BLUE = "#70a7ff"
FONT = "DejaVu Sans"


# Short Turkish explanations for common TCP ports. Other assigned ports use
# the official IANA service description bundled with the application.
COMMON_PORT_PURPOSES = {
    1: ("TCPMUX", "TCP hizmet çoklayıcısı; tek bağlantı üzerinden birden fazla TCP hizmetini seçmeye yarar."),
    7: ("Echo", "Gelen veriyi geri yansıtan tanılama hizmeti."),
    9: ("Discard", "Gelen veriyi işlem yapmadan atan eski bir tanılama hizmeti."),
    13: ("Daytime", "Sunucudan basit tarih ve saat bilgisi almak için kullanılır."),
    20: ("FTP data", "FTP'nin etkin kipte dosya verisi aktarmak için kullandığı port."),
    21: ("FTP", "Dosya aktarımı için FTP kontrol bağlantısı."),
    22: ("SSH", "Şifreli uzak terminal bağlantısı ve güvenli dosya aktarımı."),
    23: ("Telnet", "Şifresiz uzak terminal erişimi; güvenli olmadığı için modern sistemlerde önerilmez."),
    25: ("SMTP", "E-posta sunucuları arasında ileti aktarımı."),
    37: ("Time", "Ağ üzerinden basit saat bilgisi sağlar."),
    43: ("WHOIS", "Alan adı ve IP kayıt bilgilerini sorgulama."),
    53: ("DNS", "Alan adlarını IP adreslerine ve diğer DNS kayıtlarına çözer."),
    67: ("DHCP server", "DHCP sunucusundan istemcilere IP yapılandırması dağıtımı; çoğunlukla UDP kullanır."),
    68: ("DHCP client", "DHCP istemcisinin ağ yapılandırması istemesi; çoğunlukla UDP kullanır."),
    69: ("TFTP", "Basit, oturum açma içermeyen dosya aktarımı; ağ cihazı kurulumlarında görülebilir."),
    80: ("HTTP", "Şifrelenmemiş web trafiği ve web API'leri."),
    88: ("Kerberos", "Ağlarda merkezi kimlik doğrulama ve bilet tabanlı oturum açma."),
    110: ("POP3", "E-posta kutusundan iletileri indirme."),
    111: ("RPCbind", "Uzak yordam çağrısı hizmetlerinin ağ portlarını bulmaya yardımcı olur."),
    123: ("NTP", "Bilgisayarların saatlerini ağ üzerinden eşitleme; çoğunlukla UDP kullanır."),
    135: ("MSRPC", "Windows RPC uç noktası eşleme ve bazı uzaktan yönetim iletişimleri."),
    137: ("NetBIOS Name Service", "Eski Windows ağlarında NetBIOS ad çözümleme; çoğunlukla UDP kullanır."),
    138: ("NetBIOS Datagram", "Eski Windows ağlarında NetBIOS datagram iletişimi; çoğunlukla UDP kullanır."),
    139: ("NetBIOS Session", "Eski Windows dosya ve yazıcı paylaşımı oturumları."),
    143: ("IMAP", "E-postayı sunucuda tutup klasörleri ve ileti durumlarını eşitleme."),
    161: ("SNMP", "Ağ cihazlarının durumunu izleme ve yönetme; çoğunlukla UDP kullanır."),
    162: ("SNMP Trap", "Ağ cihazlarından izleme sistemlerine olay ve uyarı gönderme; çoğunlukla UDP kullanır."),
    179: ("BGP", "İnternet ve büyük ağlar arasında yönlendirme bilgisi alışverişi."),
    389: ("LDAP", "Dizin hizmetlerinde kullanıcı, grup ve cihaz bilgilerini sorgulama."),
    443: ("HTTPS", "TLS ile şifrelenmiş web siteleri ve web API'leri."),
    445: ("SMB", "Windows dosya ve yazıcı paylaşımı; internete açık bırakılması risklidir."),
    465: ("SMTPS", "TLS ile şifrelenmiş SMTP e-posta gönderimi."),
    514: ("Syslog", "Sistem ve ağ cihazlarından günlük iletilerini toplama; çoğunlukla UDP kullanır."),
    515: ("LPD", "Ağ üzerinden yazdırma kuyruğu ve yazıcı işi aktarımı."),
    587: ("SMTP Submission", "E-posta istemcilerinin kimlik doğrulamalı ileti gönderimi."),
    631: ("IPP", "Internet Printing Protocol ile ağ yazdırma."),
    636: ("LDAPS", "TLS ile şifrelenmiş LDAP dizin sorguları."),
    873: ("rsync", "Dosya ve klasörleri uzak sistemlerle eşitleme."),
    993: ("IMAPS", "TLS ile şifrelenmiş IMAP e-posta erişimi."),
    995: ("POP3S", "TLS ile şifrelenmiş POP3 e-posta indirme."),
    1433: ("Microsoft SQL Server", "Microsoft SQL Server veritabanı bağlantıları."),
    1521: ("Oracle Database", "Oracle Database istemci bağlantıları."),
    1723: ("PPTP", "Eski VPN tünelleme protokolü; güncel güvenlik ihtiyaçları için önerilmez."),
    1883: ("MQTT", "IoT cihazları ve uygulamaları arasında hafif mesajlaşma."),
    2049: ("NFS", "Unix/Linux sistemlerinde ağ üzerinden dosya paylaşımı."),
    2375: ("Docker API", "Şifrelenmemiş Docker uzaktan yönetim API'si; ağa açık bırakılması çok risklidir."),
    2376: ("Docker API TLS", "TLS korumalı Docker uzaktan yönetim API'si."),
    3000: ("Uygulama geliştirme", "Sık kullanılan web geliştirme portu; tek başına belirli bir servisi göstermez."),
    3306: ("MySQL", "MySQL/MariaDB veritabanı bağlantıları."),
    3389: ("RDP", "Windows Remote Desktop ile grafiksel uzak masaüstü bağlantısı."),
    5432: ("PostgreSQL", "PostgreSQL veritabanı bağlantıları."),
    5672: ("AMQP", "Mesaj kuyruğu sistemleri arasında AMQP iletişimi."),
    5900: ("VNC", "Grafiksel masaüstüne uzaktan erişim."),
    5985: ("WinRM HTTP", "Windows uzaktan yönetim iletişimi; şifreleme yapılandırmasını ayrıca değerlendirin."),
    5986: ("WinRM HTTPS", "TLS üzerinden Windows uzaktan yönetim iletişimi."),
    6379: ("Redis", "Redis bellek içi veri deposu bağlantıları."),
    6443: ("Kubernetes API", "Kubernetes kümesinin yönetim API'si."),
    8080: ("HTTP alternate", "Alternatif web, uygulama sunucusu veya HTTP proxy portu."),
    8443: ("HTTPS alternate", "Alternatif HTTPS ve web yönetim arayüzü portu."),
    8888: ("HTTP alternate", "Sık kullanılan alternatif web uygulaması/geliştirme portu."),
    9200: ("Elasticsearch", "Elasticsearch HTTP API ve arama/veri sorguları."),
    9418: ("Git", "Git'in yerel protokolüyle depo aktarımı; şifreleme içermez."),
    11211: ("Memcached", "Memcached dağıtık bellek önbelleği hizmeti."),
    27017: ("MongoDB", "MongoDB veritabanı bağlantıları."),
}

COMMON_PORT_PURPOSES_EN = {
    1: "TCP service multiplexer for selecting services over a TCP connection.",
    7: "Echo service that sends received data back for diagnostics.",
    9: "Legacy diagnostic service that discards received data.",
    13: "Provides basic date and time information over a network.",
    20: "FTP data channel, traditionally used in active FTP mode.",
    21: "FTP control connection for file transfer sessions.",
    22: "Encrypted remote shell access and secure file transfer (SSH/SFTP).",
    23: "Unencrypted remote terminal access; not recommended on modern systems.",
    25: "SMTP mail transfer between mail servers.",
    37: "Simple network time service.",
    43: "WHOIS lookup for domain and IP registration records.",
    53: "DNS queries that resolve domain names and other DNS records.",
    67: "DHCP server traffic for assigning client network configuration; usually UDP.",
    68: "DHCP client traffic for requesting network configuration; usually UDP.",
    69: "Simple unauthenticated file transfer, sometimes used for device provisioning.",
    80: "Unencrypted web traffic and web APIs (HTTP).",
    88: "Kerberos ticket-based authentication in managed networks.",
    110: "POP3 access for downloading email from a mailbox.",
    111: "RPC service discovery and port mapping (rpcbind).",
    123: "Network time synchronization (NTP); usually UDP.",
    135: "Windows RPC endpoint mapping and related remote communication.",
    137: "NetBIOS name resolution on legacy Windows networks; usually UDP.",
    138: "NetBIOS datagram communication on legacy Windows networks; usually UDP.",
    139: "NetBIOS session-based file and printer sharing.",
    143: "IMAP access for synchronizing email and mailbox state.",
    161: "SNMP network device monitoring and management; usually UDP.",
    162: "SNMP trap notifications from network devices; usually UDP.",
    179: "BGP routing information exchange between networks.",
    389: "LDAP directory queries for users, groups, and devices.",
    443: "TLS-encrypted websites and web APIs (HTTPS).",
    445: "SMB file and printer sharing, commonly on Windows networks.",
    465: "SMTP email submission over TLS (SMTPS).",
    514: "Syslog message collection; usually UDP.",
    515: "LPD network printing and print queue traffic.",
    587: "Authenticated email submission from clients to mail servers.",
    631: "Network printing using IPP.",
    636: "LDAP directory queries protected with TLS (LDAPS).",
    873: "Rsync remote file synchronization.",
    993: "IMAP email access protected with TLS (IMAPS).",
    995: "POP3 email download protected with TLS (POP3S).",
    1433: "Microsoft SQL Server database connections.",
    1521: "Oracle Database client connections.",
    1723: "Legacy PPTP VPN tunneling; not recommended for modern security.",
    1883: "Lightweight MQTT messaging, often used by IoT devices.",
    2049: "NFS network file sharing on Unix/Linux systems.",
    2375: "Unencrypted Docker remote API; exposing it is highly risky.",
    2376: "Docker remote API protected with TLS.",
    3000: "Common web development port; it does not identify one specific service.",
    3306: "MySQL or MariaDB database connections.",
    3389: "Windows Remote Desktop (RDP).",
    5432: "PostgreSQL database connections.",
    5672: "AMQP messaging between message brokers and clients.",
    5900: "VNC remote graphical desktop access.",
    5985: "Windows Remote Management over HTTP; review encryption configuration.",
    5986: "Windows Remote Management protected with HTTPS/TLS.",
    6379: "Redis in-memory data store connections.",
    6443: "Kubernetes cluster management API.",
    8080: "Alternate web, application server, or HTTP proxy port.",
    8443: "Alternate HTTPS or web administration port.",
    8888: "Common alternate web application or development port.",
    9200: "Elasticsearch HTTP API and search/data queries.",
    9418: "Git native protocol for repository transfer; it is not encrypted.",
    11211: "Memcached distributed memory cache service.",
    27017: "MongoDB database connections.",
}


def load_iana_tcp_registry(csv_path: Path) -> dict[int, list[tuple[str, str]]]:
    """Load IANA's TCP assignments; missing ports are intentionally unassigned."""
    assignments: dict[int, list[tuple[str, str]]] = {}
    if not csv_path.is_file():
        return assignments
    try:
        with csv_path.open("r", encoding="utf-8-sig", newline="") as source:
            for row in csv.DictReader(source):
                if row.get("Transport Protocol", "").strip().casefold() != "tcp":
                    continue
                service = " ".join(row.get("Service Name", "").split())
                description = " ".join(row.get("Description", "").split())
                port_spec = row.get("Port Number", "").strip()
                for item in port_spec.split(","):
                    match = re.fullmatch(r"(\d+)(?:\s*-\s*(\d+))?", item.strip())
                    if not match:
                        continue
                    first = int(match.group(1))
                    last = int(match.group(2) or first)
                    if first < 0 or last > 65535 or last < first:
                        continue
                    for port in range(first, last + 1):
                        entry = (service, description)
                        if entry not in assignments.setdefault(port, []):
                            assignments[port].append(entry)
    except (OSError, csv.Error):
        return {}
    return assignments


def port_purpose(port: int, service: str = "", language: str = "Türkçe") -> str:
    common = COMMON_PORT_PURPOSES.get(port)
    if common:
        return COMMON_PORT_PURPOSES_EN.get(port, common[1]) if language != "Türkçe" else common[1]
    service = service.strip()
    if service and service.casefold() != "unknown":
        return f"Nmap bu portta {service} hizmetini tanıdı. Port numarası tek başına çalışan hizmeti kesinleştirmez."
    return "Bu port için özel bir IANA hizmeti bilinmiyor; uygulamalar bu numarayı kendi amaçlarıyla kullanabilir."


EN_TEXT = {
    "Dil Merkezi": "Language Center",
    "Kurulu dilleri kullan; katalogdan indir veya güvenilir bir JSON paketi içe aktar.": "Select an installed language, download from a catalog, or import a trusted JSON pack.",
    "Dil": "Language",
    "Kod": "Code",
    "Durum": "Status",
    "Yerleşik / kurulu": "Built in / installed",
    "İndirilebilir": "Available to download",
    "İndirilebilir katalog ayarlı değil": "No downloadable language catalog is configured",
    "Seçili dili kullan / indir": "Use / download selected",
    "JSON paketi içe aktar…": "Import JSON pack…",
    "Kataloğu yenile": "Refresh catalog",
    "Katalog adresi…": "Catalog URL…",
    "NEXMAP   /   AĞ KEŞİF MASASI": "NEXMAP   /   NETWORK SCAN DESK",
    "Ağını daha net gör.": "See your network more clearly.",
    "?  Nasıl kullanılır?": "?  How to use",
    "▤  Port kataloğu": "▤  Port catalog",
    "Türkçe": "Turkish",
    "English": "English",
    "Yeni tarama": "New scan",
    "HEDEF": "TARGET",
    "PORTLAR": "PORTS",
    "PROFİL": "PROFILE",
    "Hızlı kontrol": "Quick check",
    "Servis tanıma": "Service detection",
    "▶  Taramayı başlat": "▶  Start scan",
    "Tek bir IP ya da alan adı · Portları boş bırakırsan en yaygın 1.000 TCP portu taranır": "One IP or hostname · Blank ports scans the 1,000 most common TCP ports",
    "IP/CIDR/alan adı listesi · Port alanı boşsa en yaygın 1.000 TCP portu taranır": "IP/CIDR/hostname list · Blank ports scans the 1,000 most common TCP ports",
    "Örnek bilgileri doldur": "Fill example values",
    "Hazır · Hedefini girerek başlayabilirsin": "Ready · Enter a target to begin",
    "TARAMA SONUÇLARI": "SCAN RESULTS",
    "◈  Örnek sonuçları gör": "◈  Show example results",
    "  ◈  Okunabilir sonuç  ": "  ◈  Readable results  ",
    "  { }  Ham Nmap çıktısı  ": "  { }  Raw Nmap output  ",
    "AÇIK PORT": "OPEN PORTS",
    "SÜRE": "DURATION",
    "PORT / PROTOKOL": "PORT / PROTOCOL",
    "DURUM": "STATE",
    "SERVİS": "SERVICE",
    "SÜRÜM": "VERSION",
    "EK BİLGİ": "EXTRA INFO",
    "NE İÇİN KULLANILIR?": "COMMON PURPOSE",
    "Nmap'in terminal çıktısı": "Nmap terminal output",
    "Çıktıyı kaydet": "Save output",
    "Nmap bilgisayarında çalışır  ·  Yalnızca izinli sistemleri tara": "Nmap runs locally · Scan only authorized systems",
    "①  Hedefini yaz veya örnek bilgileri doldur\n②  Hızlı kontrol ya da servis tanımayı seç\n③  Taramayı başlat · Sonuçları burada incele\n\nİpucu: Yalnızca tarama iznin olan cihazları hedefle.": "①  Enter a target or fill the example\n②  Choose Quick Check or Service Detection\n③  Start the scan · Review results here\n\nTip: Scan only systems you are authorized to assess.",
    "Nmap kontrol ediliyor": "Checking Nmap",
    "Nmap bulunamadı": "Nmap not found",
    "Nmap hazır": "Nmap ready",
    "İlk taramanı yap": "Run your first scan",
    "NEXMAP  /  HIZLI REHBER": "NEXMAP  /  QUICK GUIDE",
    "Hedefi yaz": "Enter a target",
    "Kendi cihazının IP adresini veya izinli olduğun bir sunucu alan adını gir.": "Enter your device's IP or a server hostname you are authorized to scan.",
    "İzinli IP, alan adı veya CIDR ağını gir; birden fazla hedefi virgülle ayır.": "Enter authorized IP, hostname, or CIDR targets; separate multiple targets with commas.",
    "Portları seç": "Choose ports",
    "Örnek: 22,80,443. Boş bırakırsan en yaygın 1.000 TCP portu taranır.": "Example: 22,80,443. Leave blank to scan the 1,000 most common TCP ports.",
    "Profili seç ve tara": "Choose a profile and scan",
    "Hızlı kontrol temel port durumlarını bulur. Servis tanıma, servis adı ve sürümünü de araştırır.": "Quick Check finds port states. Service Detection also probes service names and versions.",
    "Regular, Quick, Intense veya diğer profillerden birini seç; Nmap komutunu başlamadan önce kontrol et.": "Choose Regular, Quick, Intense, or another profile; review the Nmap command before starting.",
    "Örnek: 192.168.1.1  ·  Portlar: 22,80,443  ·  Regular scan": "Example: 192.168.1.1  ·  Ports: 22,80,443  ·  Regular scan",
    "Sonucu incele": "Review results",
    "Okunabilir sonuç sekmesinde açık portları gör. Ham Nmap çıktısı sekmesinden ayrıntıyı inceleyip kaydet.": "See open ports in Readable Results. Review details in Raw Nmap Output and save them.",
    "Örneği forma doldur": "Fill example values",
    "Kapat": "Close",
    "TCP PORT KATALOĞU": "TCP PORT CATALOG",
    "0–65.535 arasındaki 65.536 TCP portunun tamamı": "All 65,536 TCP port numbers, 0–65,535",
    "Tüm TCP portları tek listede gösterilir; dikey kaydır veya port, servis adı ve açıklama ara. Kayıtlı port numarası çalışan servisi tek başına kanıtlamaz.": "All TCP ports appear in one list; scroll or search by number, service, or description. Registration does not prove a service is running.",
    "TCP 0–65.535": "TCP 0–65,535",
    "1–65.535 arasındaki tüm portları incele": "Browse all ports from 1 to 65,535",
    "TCP 1–65.535": "TCP 1–65,535",
    "Port numarası, servis adı veya açıklama ara · Sayfalar 200 port gösterir · Kayıtlı port numarası çalışan servisi tek başına kanıtlamaz.": "Search by port number, service, or description · Pages show 200 ports · Registration does not prove a service is running.",
    "TCP PORT": "TCP PORT",
    "SERVİS / ATAMA": "SERVICE / ASSIGNMENT",
    "IANA KAYDI": "IANA REGISTRY",
    "NE İŞE YARAR?": "PURPOSE",
    "Açıklama detayı · Bir satır seç": "Description details · Select a row",
    "Bir port satırına tıklayarak açıklamanın tamamını gör.": "Select a port row to see its full description.",
    "Sonuç yok": "No results",
    "Eşleşen port bulunamadı": "No matching ports",
    "Atanmamış / özel kullanım": "Unassigned / private use",
    "Nexmap · TCP port kataloğu": "Nexmap · TCP port catalog",
    "Nexmap · Komut geçmişi": "Nexmap · Command history",
    "Nexmap · Birleşik envanter ve topoloji": "Nexmap · Merged inventory and topology",
    "ZAMANLAMA": "TIMING",
    "NSE BETİĞİ": "NSE SCRIPT",
    "ÖZEL BETİK ADI": "CUSTOM SCRIPT NAME",
    "Paket izleme / Packet trace": "Packet trace",
    "Host ayrıntısı (-O)": "Host details (-O)",
    "Yol keşfi (--traceroute)": "Traceroute",
    "EK NMAP SEÇENEKLERİ": "EXTRA NMAP OPTIONS",
    "Ek Nmap seçenekleri ayrıştırılamadı": "Could not parse extra Nmap options",
    "Ek seçenek sayısı 80'i geçemez.": "No more than 80 extra options are allowed.",
    "Bir Nmap seçeneğinin değeri eksik veya geçersiz.": "An Nmap option value is missing or invalid.",
    "Hedef listesi ve çıktı dosyası seçeneklerini bu alana yazma; bunları Nexmap yönetir.": "Do not enter target-list or output-file options here; Nexmap manages those.",
    "Yalnızca Nmap seçenekleri gir; hedefleri Hedef alanına yaz.": "Enter Nmap options only; put targets in the Target field.",
    "Son Nmap seçeneğinin değeri eksik.": "The last Nmap option is missing its value.",
    "Sonuçlarda ara": "Search results",
    "Durdur": "Stop",
    "TARAMA DURUMU": "SCAN STATUS",
    "HOST / ADDRESS": "HOST / ADDRESS",
    "STATE": "STATE",
    "OPEN PORTS": "OPEN PORTS",
    "MAC": "MAC",
    "VENDOR": "VENDOR",
    "UPTIME": "UPTIME",
    "OPERATING SYSTEM": "OPERATING SYSTEM",
    "Port numarası, servis adı veya açıklama ara · Sayfalar 200 port gösterir · Kayıtlı port numarası çalışan servisi tek başına kanıtlamaz.": "Search by port number, service, or description · Pages show 200 ports · Registration does not prove a service is running.",
    "NMAP KOMUTU": "NMAP COMMAND",
    "Komut geçmişi": "Command history",
    "Birleştirilmiş envanter / topoloji": "Merged inventory / topology",
    "Birleşik envanter": "Merged inventory",
    "TOP AĞ ENVANTERİ": "NETWORK INVENTORY",
    "TARAMA BİRLEŞTİRME": "SCAN AGGREGATION",
    "Oturum envanteri ve ağ görünümü": "Session inventory and network view",
    "  Birleştirilmiş envanter  ": "  Merged inventory  ",
    "  Topoloji görünümü  ": "  Topology view  ",
    "HOST": "HOST",
    "HOST / ADRES": "HOST / ADDRESS",
    "DURUM": "STATE",
    "AÇIK PORTLAR": "OPEN PORTS",
    "MAC": "MAC",
    "ÜRETİCİ": "VENDOR",
    "ÇALIŞMA SÜRESİ": "UPTIME",
    "İŞLETİM SİSTEMİ": "OPERATING SYSTEM",
    "Sonuçlarda ara": "Search results",
    "Yol keşfi (--traceroute)": "Traceroute",
    "Taramayı durdur": "Stop scan",
    "IP, CIDR ağ adresi veya alan adlarını virgülle/boşlukla ayırın; en fazla 256 hedef girin.": "Enter IPs, CIDR networks, or hostnames separated by commas/spaces; up to 256 targets.",
    "Yoğun tarama profili": "Intense scan profile",
    "Bu profil servis/işletim sistemi algılama ve NSE probları gönderir; bazı seçenekler yükseltilmiş yetki ister. Yalnızca izinli hedeflerde kullan. Devam edilsin mi?": "This profile sends service, OS, and NSE probes; some options need elevated privileges. Use only on authorized targets. Continue?",
    "ALT AĞ": "SUBNET",
    "AÇIK PORTLAR": "OPEN PORTS",
    "ÜRETİCİ": "VENDOR",
    "ÇALIŞMA SÜRESİ": "UPTIME",
    "TCP DİZİ ANALİZİ": "TCP SEQUENCE",
    "Grupla": "Group by",
    "Alt ağa göre": "Subnet",
    "Host'a göre": "Host",
    "Alt ağ filtresi": "Subnet filter",
    "Fisheye odak": "Fisheye focus",
    "Daire: host sayısı (alt ağ) veya açık port sayısı (host)": "Circle: host count (subnet) or open ports (host)",
    "Bu filtrede kayıtlı host yok": "No hosts match this filter",
    "Eşleşen port bulunamadı": "No matching ports",
    "Önceki tarama ayarlarını seçip yeniden forma yükle.": "Select a previous scan to reload its settings into the form.",
    "KOMUT GEÇMİŞİ": "COMMAND HISTORY",
    "Seçili ayarları forma yükle": "Load selected settings",
    "Envanter boş": "Inventory is empty",
    "Önce bir veya daha fazla izinli hedefi tara. Envanter bu uygulama oturumu boyunca birleştirilir.": "Scan one or more authorized targets first. Results are merged for this application session.",
    "Host sayısı": "Host count",
    "Veri yok": "No data",
    "Kayıtlı değil": "Not registered",
    "Açık port bulunamadı.\nHam Nmap çıktısını üstteki sekmede incele.": "No open ports found.\nReview the Raw Nmap Output tab.",
    "  NSE sonuçları  ": "  NSE results  ",
    "NSE sonuçları": "NSE results",
    "NSE betik çıktısı raporlanmadı. Bu, hedefin güvenli olduğunu kanıtlamaz; seçilen betikler bu host/portlarda uygulanabilir olmayabilir.": "No NSE script output was reported. This does not prove the target is safe; selected scripts may not apply to these hosts or ports.",
    "Tarama tamamlandığında NSE çıktısı burada görünecek.": "NSE output will appear here when the scan completes.",
    "NSE çıktısı": "NSE output",
    "NSE betikleri için port taraması gerekir; Ping scan yerine bir TCP/UDP profil seç.": "NSE scripts need a port scan; choose a TCP/UDP profile instead of Ping scan.",
    "Tarama hatası": "Scan error",
    "Geçersiz hedef": "Invalid target",
    "Tek bir geçerli IPv4/IPv6 adresi veya alan adı girin.": "Enter one valid IPv4/IPv6 address or hostname.",
    "Geçersiz portlar": "Invalid ports",
    "Örnek: 22,80,443 veya 1-1024,8080. Portlar 1–65535 arasında olmalı.": "Example: 22,80,443 or 1-1024,8080. Ports must be between 1 and 65,535.",
    "Nmap bulunamadı": "Nmap not found",
    "Önce dağıtımınızın paket yöneticisiyle Nmap'i yükleyin. Kurulum adımları README'de.": "Install Nmap with your distribution's package manager. See the README for instructions.",
    "NSE betiği": "NSE script",
    "Özel betik alanına betik adı veya virgülle ayrılmış adlar gir; yol ve ek komut yazma.": "Enter an NSE script name or comma-separated names; do not enter paths or shell commands.",
    "Zafiyet betikleri": "Vulnerability scripts",
    "NSE zafiyet betikleri hedefe ek test istekleri gönderir. Yalnızca tarama iznin olan hedeflerde kullan. Devam edilsin mi?": "NSE vulnerability scripts send additional probes. Use only against authorized targets. Continue?",
    "Host ayrıntıları": "Host details",
    "Host detayları": "Host details",
    "Nmap seçenekleri": "Nmap options",
    "-O işletim sistemi ve TCP/IP dizi analizi için ek, etkin problar gönderir ve yükseltilmiş ağ yetkisi gerektirebilir. Devam edilsin mi?": "-O sends additional active probes for OS and TCP/IP sequence analysis and may require elevated network privileges. Continue?",
    "Katalogda aranacak metin": "Search the catalog",
    "Nmap kontrol ediliyor": "Checking Nmap",
    "Nmap bulunamadı": "Nmap not found",
    "Nmap hazır": "Nmap ready",
    "Nmap gerekli · README'ye bakın": "Nmap required · See README",
    "Nexmap çıktısını kaydet": "Save Nexmap output",
    "Metin": "Text",
    "Tüm dosyalar": "All files",
    "Örnek görünüm": "Example view",
    "Bu satırlar yalnızca arayüz demosudur. Kaydetmek için gerçek bir tarama başlat.": "These rows are only an interface demo. Run a real scan before saving.",
    "Çıktı yok": "No output",
    "Kaydetmek için önce bir tarama yapın.": "Run a scan before saving.",
    "NSE zafiyet betikleri hedefe ek test istekleri gönderir. Yalnızca tarama iznin olan hedeflerde kullan. Devam edilsin mi?": "NSE vulnerability scripts send additional probes. Use them only on targets you are authorized to scan. Continue?",
    "-O işletim sistemi ve TCP/IP dizi analizi için ek, etkin problar gönderir ve yükseltilmiş ağ yetkisi gerektirebilir. Devam edilsin mi?": "-O sends additional active probes for OS and TCP/IP sequence analysis and may require elevated network privileges. Continue?",
    "Alt ağ filtresi CIDR biçiminde olmalı; örnek: 192.168.1.0/24": "Subnet filter must use CIDR notation; example: 192.168.1.0/24",
    "Alt ağ gruplaması IP adreslerinden yaklaşık olarak çıkarılır; çizgiler gerçek yönlendirme bağlantısı değildir.": "Subnet groups are inferred from IP addresses; lines do not represent actual network routes.",
    "Alt ağ grupları IP öneklerinden türetilmiştir; ağ bağlantıları ölçülmez.": "Subnet groups are inferred from IP prefixes; network links are not measured.",
    "Bu filtrede kayıtlı host yok": "No hosts match this filter",
}

BUILTIN_PROFILES = {
    "Regular scan": "Normal tarama",
    "Quick scan": "Hızlı tarama",
    "Quick scan plus": "Hızlı tarama artı",
    "Intense scan": "Yoğun tarama",
    "Intense scan plus UDP": "Yoğun tarama + UDP",
    "Intense scan, all TCP ports": "Yoğun tarama · tüm TCP portları",
    "Ping scan": "Ping taraması",
}


def valid_target(value: str) -> bool:
    value = value.strip()
    targets = [item for item in re.split(r"[\s,]+", value) if item]
    if not targets or len(targets) > 256 or len(value) > 4096 or any(item.startswith("-") for item in targets):
        return False
    for target in targets:
        try:
            ipaddress.ip_address(target)
            continue
        except ValueError:
            pass
        try:
            ipaddress.ip_network(target, strict=False)
            continue
        except ValueError:
            pass
        if "/" in target or ".." in target:
            return False
        try:
            ascii_name = target.rstrip(".").encode("idna").decode("ascii")
        except UnicodeError:
            return False
        if not all(len(label) <= 63 and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label) for label in ascii_name.split(".")):
            return False
    return True


def valid_ports(value: str) -> bool:
    if not value.strip():
        return True
    if not re.fullmatch(r"[0-9,\-]+", value):
        return False
    for item in value.split(","):
        if not item:
            return False
        parts = item.split("-")
        if len(parts) > 2 or any(not p.isdigit() for p in parts):
            return False
        nums = [int(p) for p in parts]
        if any(n < 1 or n > 65535 for n in nums) or (len(nums) == 2 and nums[0] > nums[1]):
            return False
    return True


def extract_nse_outputs(root: ET.Element, target: str) -> list[tuple[str, str, str, str]]:
    """Return host- and port-level NSE output records from Nmap XML."""
    findings: list[tuple[str, str, str, str]] = []
    for host in root.findall("host"):
        addresses = [node.attrib.get("addr", "") for node in host.findall("address") if node.attrib.get("addrtype") in ("ipv4", "ipv6")]
        address = addresses[0] if addresses else target
        name = next((node.attrib.get("name", "") for node in host.findall("./hostnames/hostname") if node.attrib.get("name")), "")
        display_host = f"{name} ({address})" if name and name != address else address
        for script in host.findall("./hostscript/script"):
            findings.append((display_host, "host", script.attrib.get("id", "NSE"), script.attrib.get("output", "")))
        for port in host.findall("./ports/port"):
            location = f"{port.attrib.get('portid', '?')}/{port.attrib.get('protocol', 'tcp')}"
            for script in port.findall("script"):
                findings.append((display_host, location, script.attrib.get("id", "NSE"), script.attrib.get("output", "")))
    return findings


class Nexmap(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Nexmap")
        self.geometry("1180x790")
        self.minsize(900, 650)
        self.configure(bg=BG)
        self.events: queue.Queue = queue.Queue()
        self.running = False
        self.scan_process: subprocess.Popen | None = None
        self.is_demo = False
        self.last_raw = ""
        self.last_xml = ""
        self.last_target = ""
        self.language_var = tk.StringVar(value="Türkçe")
        self.command_history: list[dict[str, object]] = []
        self.inventory: dict[str, dict[str, object]] = {}
        self.last_command: list[str] = []
        self.state_dir = Path.home() / ".config" / "nexmap"
        self.scan_archive = self.state_dir / "scans"
        self.profile_file = self.state_dir / "profiles.json"
        self.language_dir = self.state_dir / "languages"
        self.language_catalog_file = self.state_dir / "language-catalog.json"
        self.language_catalog_url = self._load_language_catalog_url()
        self.remote_languages: list[dict[str, str]] = []
        self.language_packs: dict[str, dict[str, str]] = {}
        self.builtin_language_codes: set[str] = set()
        self.language_names: dict[str, str] = {"Türkçe": "tr", "English": "en"}
        self._load_builtin_languages()
        self._load_language_packs()
        self.custom_profiles = self._load_custom_profiles()
        self.port_registry = load_iana_tcp_registry(Path(__file__).resolve().parent / "assets" / "iana-service-port-registry.csv")
        self.logo_image = None
        self._setup_style()
        self._build()
        self._build_menus()
        self._update_custom_script_state()
        self._refresh_command_preview()
        self._apply_language()
        self.after(100, self._process_events)
        self._check_nmap()

    def _load_builtin_languages(self) -> None:
        source = Path(__file__).resolve().parent / "languages" / "builtin-languages.json"
        try:
            payload = json.loads(source.read_text(encoding="utf-8"))
            keys, locales = payload.get("keys"), payload.get("languages")
            if not isinstance(keys, list) or not isinstance(locales, list):
                return
            for locale in locales:
                if not isinstance(locale, dict):
                    continue
                name, code, values = locale.get("name"), locale.get("code"), locale.get("values")
                if (not isinstance(name, str) or not isinstance(code, str) or not isinstance(values, list)
                        or len(values) != len(keys) or name in self.language_names
                        or not re.fullmatch(r"[a-z]{2,3}", code) or code in self.language_names.values()):
                    continue
                translations = {key: value for key, value in zip(keys, values)
                                if isinstance(key, str) and isinstance(value, str)}
                self.language_names[name] = code
                self.language_packs[name] = translations
                self.builtin_language_codes.add(code)
        except (OSError, UnicodeError, ValueError, AttributeError):
            return

    def _load_language_packs(self) -> None:
        try:
            self.language_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            return
        for path in self.language_dir.glob("*.json"):
            try:
                pack = json.loads(path.read_text(encoding="utf-8"))
                name, code, translations = pack.get("name"), pack.get("code"), pack.get("translations")
                if (isinstance(name, str) and name not in self.language_names and 1 <= len(name) <= 40 and isinstance(code, str)
                        and re.fullmatch(r"[a-z]{2,3}(?:-[A-Z]{2})?", code)
                        and code not in self.language_names.values()
                        and isinstance(translations, dict) and len(translations) <= 5000):
                    clean = {str(k): str(v) for k, v in translations.items()
                             if isinstance(k, str) and isinstance(v, str) and len(k) <= 500 and len(v) <= 500}
                    self.language_names[name] = code
                    self.language_packs[name] = clean
            except (OSError, ValueError, AttributeError):
                continue

    def _load_language_catalog_url(self) -> str:
        try:
            value = json.loads(self.language_catalog_file.read_text(encoding="utf-8")).get("url", "")
            return value if isinstance(value, str) and value.startswith("https://") else ""
        except (OSError, ValueError, AttributeError):
            return ""

    def _load_custom_profiles(self) -> dict[str, dict[str, object]]:
        try:
            payload = json.loads(self.profile_file.read_text(encoding="utf-8"))
            return {str(name): value for name, value in payload.items()
                    if isinstance(name, str) and isinstance(value, dict)
                    and value.get("base") in {"Regular scan", "Quick scan", "Quick scan plus", "Intense scan", "Intense scan plus UDP", "Intense scan, all TCP ports", "Ping scan"}}
        except (OSError, ValueError, AttributeError):
            return {}

    def _change_language(self, _event: object = None) -> None:
        self._apply_language()
        self._refresh_command_preview()
        self._refresh_profile_labels()
        if hasattr(self, "app_menu"):
            self._refresh_menus()

    def _translate(self, text: str) -> str:
        language = self.language_var.get()
        if language == "English":
            return EN_TEXT.get(text, text)
        if language in self.language_packs:
            translations = self.language_packs[language]
            if self.language_names.get(language) in self.builtin_language_codes:
                return translations.get(text, EN_TEXT.get(text, text))
            return translations.get(text, text)
        return text

    def install_language_pack(self) -> None:
        self.open_language_center()

    def _fetch_https_json(self, url: str, limit: int = 1_000_000) -> object:
        if not url.startswith("https://"):
            raise ValueError("İndirme adresi HTTPS ile başlamalı.")
        request = urllib.request.Request(url, headers={"User-Agent": "Nexmap/2 language-center"})
        with urllib.request.urlopen(request, timeout=15) as response:
            if not response.geturl().startswith("https://"):
                raise ValueError("İndirme bağlantısı HTTPS dışına yönlendirildi.")
            raw = response.read(limit + 1)
        if len(raw) > limit:
            raise ValueError(f"Dosya boyutu {limit // 1_000_000} MB sınırını aşıyor.")
        return json.loads(raw.decode("utf-8"))

    def _install_language_data(self, pack: object) -> str:
        if not isinstance(pack, dict):
            raise ValueError("Dil paketi JSON nesnesi olmalı.")
        name, code, translations = pack.get("name"), pack.get("code"), pack.get("translations")
        if not (isinstance(name, str) and 1 <= len(name) <= 40 and isinstance(code, str)
                and re.fullmatch(r"[a-z]{2,3}(?:-[A-Z]{2})?", code)
                and code not in {"en", "tr"} and isinstance(translations, dict)
                and 1 <= len(translations) <= 5000):
            raise ValueError("Paket biçimi geçersiz; name, code ve translations alanları gerekir.")
        if name in {"Türkçe", "English"} or any(n != name and c == code for n, c in self.language_names.items()):
            raise ValueError("Bu dil kodu zaten kurulu veya yerleşik.")
        clean = {str(k): str(v) for k, v in translations.items()
                 if isinstance(k, str) and isinstance(v, str) and len(k) <= 500 and len(v) <= 500}
        if not clean:
            raise ValueError("Çeviri metni bulunamadı.")
        self.language_dir.mkdir(parents=True, exist_ok=True)
        (self.language_dir / f"{code}.json").write_text(
            json.dumps({"name": name, "code": code, "translations": clean}, ensure_ascii=False, indent=2), encoding="utf-8")
        self.language_names[name] = code
        self.language_packs[name] = clean
        self.language_box.configure(values=tuple(self.language_names))
        self.language_var.set(name)
        self._change_language()
        return name

    def open_language_center(self) -> None:
        window = tk.Toplevel(self)
        window.title("Dil Merkezi")
        window.geometry("700x470")
        window.minsize(570, 360)
        window.configure(bg=BG)
        ttk.Label(window, text="Dil Merkezi", font=(FONT, 17, "bold")).pack(anchor="w", padx=18, pady=(16, 4))
        ttk.Label(window, text="Kurulu dilleri kullan; katalogdan indir veya güvenilir bir JSON paketi içe aktar.",
                  wraplength=650).pack(anchor="w", padx=18, pady=(0, 12))
        columns = ("name", "code", "status")
        tree = ttk.Treeview(window, columns=columns, show="headings", height=11, selectmode="browse")
        tree.heading("name", text="Dil")
        tree.heading("code", text="Kod")
        tree.heading("status", text="Durum")
        tree.column("name", width=230)
        tree.column("code", width=90, anchor="center")
        tree.column("status", width=300)
        tree.pack(fill="both", expand=True, padx=18)
        status_text = "İndirilebilir katalog ayarlı değil" if not self.language_catalog_url else "Katalog güncelleniyor…"
        status = ttk.Label(window, text=status_text, wraplength=650)
        status.pack(anchor="w", padx=18, pady=(8, 0))

        def refresh_rows() -> None:
            tree.delete(*tree.get_children())
            catalog_by_code = {item["code"]: item for item in self.remote_languages}
            for name, code in self.language_names.items():
                tree.insert("", "end", iid=f"installed:{code}", values=(name, code, "Yerleşik / kurulu"))
            installed_codes = set(self.language_names.values())
            for code, item in catalog_by_code.items():
                if code not in installed_codes:
                    tree.insert("", "end", iid=f"remote:{code}", values=(item["name"], code, "İndirilebilir"))

        def refresh_catalog() -> None:
            if not self.language_catalog_url:
                status.configure(text="Katalog adresi ayarlı değil. Bir katalog URL'si tanımla veya JSON paketi içe aktar.")
                refresh_rows()
                return
            try:
                payload = self._fetch_https_json(self.language_catalog_url, 1_000_000)
                entries = payload.get("languages") if isinstance(payload, dict) else None
                if not isinstance(entries, list) or len(entries) > 1000:
                    raise ValueError("Katalog biçimi geçersiz; languages listesi bekleniyor.")
                parsed = []
                seen = set()
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    name, code, url = entry.get("name"), entry.get("code"), entry.get("url")
                    if (isinstance(name, str) and 1 <= len(name) <= 60 and isinstance(code, str)
                            and re.fullmatch(r"[a-z]{2,3}(?:-[A-Z]{2})?", code) and isinstance(url, str)
                            and url.startswith("https://") and code not in seen and code not in {"en", "tr"}):
                        parsed.append({"name": name, "code": code, "url": url})
                        seen.add(code)
                self.remote_languages = parsed
                status.configure(text=f"Katalog güncellendi: {len(parsed)} indirilebilir dil. Yalnızca listelenen gerçek paketler görünür.")
                refresh_rows()
            except (OSError, UnicodeError, ValueError, urllib.error.URLError, json.JSONDecodeError) as exc:
                status.configure(text=f"Katalog alınamadı: {exc}")

        def set_catalog() -> None:
            url = simpledialog.askstring("Dil kataloğu", "HTTPS languages.json katalog adresi:", initialvalue=self.language_catalog_url, parent=window)
            if url is None:
                return
            url = url.strip()
            if url and not url.startswith("https://"):
                messagebox.showerror("Geçersiz adres", "Katalog adresi HTTPS ile başlamalı.", parent=window)
                return
            self.language_catalog_url = url
            self.language_catalog_file.parent.mkdir(parents=True, exist_ok=True)
            self.language_catalog_file.write_text(json.dumps({"url": url}, ensure_ascii=False, indent=2), encoding="utf-8")
            refresh_catalog()

        def install_selected() -> None:
            selected = tree.selection()
            if not selected:
                messagebox.showinfo("Dil seç", "Önce listeden bir dil seç.", parent=window)
                return
            key = selected[0]
            if key.startswith("installed:"):
                name = next((n for n, c in self.language_names.items() if c == key.split(":", 1)[1]), None)
                if name:
                    self.language_var.set(name)
                    self._change_language()
                return
            code = key.split(":", 1)[1]
            item = next((entry for entry in self.remote_languages if entry["code"] == code), None)
            if not item:
                return
            try:
                name = self._install_language_data(self._fetch_https_json(item["url"]))
                refresh_rows()
                messagebox.showinfo("Dil yüklendi", f"{name} indirildi ve etkinleştirildi.", parent=window)
            except (OSError, UnicodeError, ValueError, urllib.error.URLError, json.JSONDecodeError) as exc:
                messagebox.showerror("Dil indirilemedi", str(exc), parent=window)

        def import_pack() -> None:
            path = filedialog.askopenfilename(parent=window, title="Dil paketi JSON dosyasını seç", filetypes=[("JSON", "*.json"), ("Tüm dosyalar", "*.*")])
            if not path:
                return
            try:
                if Path(path).stat().st_size > 1_000_000:
                    raise ValueError("Paket boyutu 1 MB sınırını aşıyor.")
                name = self._install_language_data(json.loads(Path(path).read_text(encoding="utf-8")))
                refresh_rows()
                status.configure(text=f"{name} içe aktarıldı ve etkinleştirildi.")
            except (OSError, UnicodeError, ValueError, json.JSONDecodeError) as exc:
                messagebox.showerror("Paket eklenemedi", str(exc), parent=window)

        buttons = ttk.Frame(window)
        buttons.pack(fill="x", padx=18, pady=14)
        ttk.Button(buttons, text="Seçili dili kullan / indir", command=install_selected).pack(side="left")
        ttk.Button(buttons, text="JSON paketi içe aktar…", command=import_pack).pack(side="left", padx=8)
        ttk.Button(buttons, text="Kataloğu yenile", command=refresh_catalog).pack(side="right")
        ttk.Button(buttons, text="Katalog adresi…", command=set_catalog).pack(side="right", padx=8)
        refresh_rows()
        if self.language_catalog_url:
            window.after(100, refresh_catalog)

    def _build_menus(self) -> None:
        self.app_menu = tk.Menu(self)
        self.file_menu = tk.Menu(self.app_menu, tearoff=False)
        self.file_menu.add_command(label="XML taraması aç…", command=self.open_scan_file)
        self.file_menu.add_command(label="Arşiv geçmişi…", command=self.open_scan_history)
        self.file_menu.add_command(label="Taramaları karşılaştır…", command=self.compare_scans)
        self.file_menu.add_separator()
        self.file_menu.add_command(label="Şu anki XML'i kaydet…", command=self.save_output)
        self.file_menu.add_command(label="Geçmişi temizle…", command=self.clear_scan_history)
        self.file_menu.add_separator()
        self.file_menu.add_command(label="Çıkış", command=self.destroy)
        self.app_menu.add_cascade(label="Dosya", menu=self.file_menu)
        self.scan_menu = tk.Menu(self.app_menu, tearoff=False)
        self.scan_menu.add_command(label="Yeni tarama", command=lambda: self.target_entry.focus_set())
        self.scan_menu.add_command(label="Taramayı başlat", command=self.start_scan, accelerator="Return")
        self.scan_menu.add_command(label="Taramayı durdur", command=self.cancel_scan)
        self.scan_menu.add_command(label="Komut geçmişi…", command=self.open_command_history)
        self.scan_menu.add_command(label="Profili kaydet…", command=self.save_profile)
        self.app_menu.add_cascade(label="Tarama", menu=self.scan_menu)
        self.tools_menu = tk.Menu(self.app_menu, tearoff=False)
        self.tools_menu.add_command(label="Host/servis envanteri ve topoloji…", command=self.open_inventory)
        self.tools_menu.add_command(label="TCP port kataloğu…", command=self.open_port_catalog)
        self.tools_menu.add_command(label="Dil Merkezi…", command=self.open_language_center)
        self.app_menu.add_cascade(label="Araçlar", menu=self.tools_menu)
        self.config(menu=self.app_menu)

    def _refresh_menus(self) -> None:
        labels = {
            "Dosya": ("File", "Dosya"), "Tarama": ("Scan", "Tarama"), "Araçlar": ("Tools", "Araçlar"),
            "XML taraması aç…": ("Open scan XML…", "XML taraması aç…"), "Arşiv geçmişi…": ("Scan archive…", "Arşiv geçmişi…"),
            "Taramaları karşılaştır…": ("Compare scans…", "Taramaları karşılaştır…"), "Şu anki XML'i kaydet…": ("Save current XML…", "Şu anki XML'i kaydet…"),
            "Geçmişi temizle…": ("Clear history…", "Geçmişi temizle…"), "Çıkış": ("Quit", "Çıkış"),
            "Yeni tarama": ("New scan", "Yeni tarama"), "Taramayı başlat": ("Start scan", "Taramayı başlat"),
            "Komut geçmişi…": ("Command history…", "Komut geçmişi…"), "Profili kaydet…": ("Save profile…", "Profili kaydet…"),
            "Taramayı durdur": ("Stop scan", "Taramayı durdur"),
            "Host/servis envanteri ve topoloji…": ("Host/service inventory and topology…", "Host/servis envanteri ve topoloji…"),
            "TCP port kataloğu…": ("TCP port catalog…", "TCP port kataloğu…"), "Dil Merkezi…": ("Language center…", "Dil Merkezi…"),
        }
        inverse = {translated: original for original, pair in labels.items() for translated in pair}
        for translations in self.language_packs.values():
            for original in labels:
                if translations.get(original):
                    inverse[translations[original]] = original
        for menu, cascade in ((self.file_menu, "Dosya"), (self.scan_menu, "Tarama"), (self.tools_menu, "Araçlar")):
            for idx in range(menu.index("end") + 1):
                try:
                    old = inverse.get(menu.entrycget(idx, "label"), menu.entrycget(idx, "label"))
                    if old in labels:
                        translated = labels[old][0] if self.language_var.get() == "English" else self._translate(old)
                        menu.entryconfigure(idx, label=translated)
                except tk.TclError:
                    pass
        for idx in range(self.app_menu.index("end") + 1):
            try:
                old = inverse.get(self.app_menu.entrycget(idx, "label"), self.app_menu.entrycget(idx, "label"))
                if old in labels:
                    translated = labels[old][0] if self.language_var.get() == "English" else self._translate(old)
                    self.app_menu.entryconfigure(idx, label=translated)
            except tk.TclError:
                pass

    def _setup_style(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background=BG)
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("TLabel", background=BG, foreground=TEXT, font=(FONT, 10))
        style.configure("Panel.TLabel", background=PANEL, foreground=TEXT, font=(FONT, 10))
        style.configure("Muted.TLabel", background=BG, foreground=MUTED, font=(FONT, 9))
        style.configure("PanelMuted.TLabel", background=PANEL, foreground=MUTED, font=(FONT, 9))
        style.configure("Title.TLabel", background=BG, foreground=TEXT, font=(FONT, 24, "bold"))
        style.configure("Section.TLabel", background=PANEL, foreground=TEXT, font=(FONT, 12, "bold"))
        style.configure("Accent.TLabel", background=BG, foreground=ACCENT, font=(FONT, 10, "bold"))
        style.configure("TButton", font=(FONT, 10), padding=(13, 9), background=PANEL_2, foreground=TEXT, borderwidth=0)
        style.map("TButton", background=[("active", "#243453")])
        style.configure("Go.TButton", font=(FONT, 10, "bold"), padding=(18, 10), background=ACCENT, foreground="#07151b")
        style.map("Go.TButton", background=[("active", "#83f2d3"), ("disabled", "#365a56")])
        style.configure("TEntry", fieldbackground="#0b1425", foreground=TEXT, insertcolor=TEXT, padding=9, borderwidth=0)
        style.configure("TCombobox", fieldbackground="#0b1425", foreground=TEXT, padding=8, arrowsize=12)
        style.map("TCombobox", fieldbackground=[("readonly", "#0b1425")], foreground=[("readonly", TEXT)])
        style.configure("TNotebook", background=PANEL, borderwidth=0, tabmargins=(0, 0, 8, 0))
        style.configure("TNotebook.Tab", background=PANEL_2, foreground=MUTED, padding=(15, 9), font=(FONT, 9, "bold"), borderwidth=0)
        style.map("TNotebook.Tab", background=[("selected", "#203653")], foreground=[("selected", ACCENT)])
        style.configure("Treeview", background="#0c1424", fieldbackground="#0c1424", foreground=TEXT, rowheight=35, borderwidth=0, font=(FONT, 10))
        style.configure("Treeview.Heading", background=PANEL_2, foreground=MUTED, padding=9, font=(FONT, 9, "bold"), borderwidth=0)
        style.map("Treeview", background=[("selected", "#1e3b4b")])
        style.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor=PANEL_2, borderwidth=0)

    def _build(self) -> None:
        page = ttk.Frame(self)
        page.pack(fill="both", expand=True)
        self.home_canvas = tk.Canvas(page, bg=BG, highlightthickness=0)
        home_scroll = ttk.Scrollbar(page, orient="vertical", command=self.home_canvas.yview)
        self.home_canvas.configure(yscrollcommand=home_scroll.set)
        self.home_canvas.pack(side="left", fill="both", expand=True)
        home_scroll.pack(side="right", fill="y")
        outer = ttk.Frame(self.home_canvas, padding=(28, 22, 28, 20))
        self.home_window = self.home_canvas.create_window((0, 0), window=outer, anchor="nw")
        outer.bind("<Configure>", lambda _event: self.home_canvas.configure(scrollregion=self.home_canvas.bbox("all")))
        self.home_canvas.bind("<Configure>", lambda event: self.home_canvas.itemconfigure(self.home_window, width=event.width))
        self.bind_all("<MouseWheel>", self._scroll_home, add="+")
        self.bind_all("<Button-4>", self._scroll_home, add="+")
        self.bind_all("<Button-5>", self._scroll_home, add="+")

        top = ttk.Frame(outer)
        top.pack(fill="x", pady=(0, 18))
        brand = ttk.Frame(top)
        brand.pack(side="left", fill="x", expand=True)
        logo_path = Path(__file__).resolve().parent / "assets" / "nexmap-logo.png"
        if logo_path.is_file():
            try:
                self.logo_image = tk.PhotoImage(file=str(logo_path)).subsample(3, 3)
                ttk.Label(brand, image=self.logo_image).pack(side="left", padx=(0, 14))
                self.iconphoto(True, self.logo_image)
            except tk.TclError:
                self.logo_image = None
        brand_copy = ttk.Frame(brand)
        brand_copy.pack(side="left", anchor="w")
        ttk.Label(brand_copy, text="NEXMAP   /   AĞ KEŞİF MASASI", style="Accent.TLabel").pack(anchor="w", pady=(0, 3))
        ttk.Label(brand_copy, text="Ağını daha net gör.", style="Title.TLabel").pack(anchor="w")
        ttk.Button(top, text="?  Nasıl kullanılır?", command=self.show_guide).pack(side="right", padx=(12, 0), pady=13)
        ttk.Button(top, text="▤  Port kataloğu", command=self.open_port_catalog).pack(side="right", padx=(12, 0), pady=13)
        self.language_box = ttk.Combobox(top, textvariable=self.language_var, values=tuple(self.language_names), state="readonly", width=19)
        self.language_box.pack(side="right", padx=(12, 0), pady=13)
        self.language_box.bind("<<ComboboxSelected>>", self._change_language)
        self.nmap_badge = ttk.Label(top, text="●  Nmap kontrol ediliyor", style="Accent.TLabel")
        self.nmap_badge.pack(side="right", anchor="ne", pady=15)

        form = ttk.Frame(outer, style="Panel.TFrame", padding=18)
        form.pack(fill="x", pady=(0, 16))
        ttk.Label(form, text="Yeni tarama", style="Section.TLabel").grid(row=0, column=0, columnspan=5, sticky="w", pady=(0, 14))
        ttk.Label(form, text="HEDEF", style="PanelMuted.TLabel").grid(row=1, column=0, sticky="w", padx=(0, 12))
        ttk.Label(form, text="PORTLAR", style="PanelMuted.TLabel").grid(row=1, column=1, sticky="w", padx=(12, 12))
        ttk.Label(form, text="PROFİL", style="PanelMuted.TLabel").grid(row=1, column=2, sticky="w", padx=(12, 12))
        self.target_var = tk.StringVar()
        self.target_entry = ttk.Combobox(form, textvariable=self.target_var, state="normal")
        self.target_entry.grid(row=2, column=0, sticky="ew", padx=(0, 12))
        self.target_entry.insert(0, "192.168.1.1")
        self.target_entry.bind("<Return>", lambda _e: self.start_scan())
        self.target_entry.bind("<KeyRelease>", self._autocomplete_target)
        self.ports_var = tk.StringVar()
        self.ports_entry = ttk.Entry(form, textvariable=self.ports_var, width=19)
        self.ports_entry.grid(row=2, column=1, sticky="ew", padx=12)
        self.ports_entry.insert(0, "")
        self.profile_var = tk.StringVar(value=BUILTIN_PROFILES["Regular scan"])
        builtin_profiles = tuple(BUILTIN_PROFILES.values())
        self.profile = ttk.Combobox(form, textvariable=self.profile_var, values=builtin_profiles + tuple(self.custom_profiles), state="readonly", width=24)
        self.profile.grid(row=2, column=2, sticky="ew", padx=12)
        self.scan_button = ttk.Button(form, text="▶  Taramayı başlat", style="Go.TButton", command=self.start_scan)
        self.scan_button.grid(row=2, column=3, sticky="e", padx=(12, 0))
        self.cancel_button = ttk.Button(form, text="■ Durdur", command=self.cancel_scan, state="disabled")
        self.cancel_button.grid(row=2, column=4, sticky="e", padx=(8, 0))
        ttk.Label(form, text="IP/CIDR/alan adı listesi · Port alanı boşsa en yaygın 1.000 TCP portu taranır", style="PanelMuted.TLabel").grid(row=3, column=0, columnspan=3, sticky="w", pady=(12, 0))
        ttk.Button(form, text="Örnek bilgileri doldur", command=self.fill_example).grid(row=3, column=3, sticky="e", padx=(12, 0), pady=(8, 0))
        ttk.Label(form, text="ZAMANLAMA", style="PanelMuted.TLabel").grid(row=4, column=0, sticky="w", padx=(0, 12), pady=(12, 4))
        ttk.Label(form, text="NSE BETİĞİ", style="PanelMuted.TLabel").grid(row=4, column=1, sticky="w", padx=12, pady=(12, 4))
        ttk.Label(form, text="ÖZEL BETİK ADI", style="PanelMuted.TLabel").grid(row=4, column=2, sticky="w", padx=12, pady=(12, 4))
        self.timing_var = tk.StringVar(value="Aggressive (T4)")
        self.timing_box = ttk.Combobox(form, textvariable=self.timing_var, state="readonly", values=("Paranoid (T0)", "Sneaky (T1)", "Polite (T2)", "Normal (T3)", "Aggressive (T4)", "Insane (T5)"))
        self.timing_box.grid(row=5, column=0, sticky="ew", padx=(0, 12))
        self.nse_var = tk.StringVar(value="Kapalı / Off")
        self.nse_box = ttk.Combobox(form, textvariable=self.nse_var, state="readonly", values=("Kapalı / Off", "Varsayılan / Default", "Güvenli / Safe", "Servis keşfi / Discovery", "Zafiyet taraması / Vulnerability", "Özel betik / Custom script"))
        self.nse_box.grid(row=5, column=1, sticky="ew", padx=12)
        self.custom_script_var = tk.StringVar()
        self.custom_script_entry = ttk.Entry(form, textvariable=self.custom_script_var)
        self.custom_script_entry.grid(row=5, column=2, sticky="ew", padx=12)
        self.nse_box.bind("<<ComboboxSelected>>", lambda _event: self._update_custom_script_state())
        options = ttk.Frame(form, style="Panel.TFrame")
        options.grid(row=4, column=3, rowspan=2, sticky="w", padx=(12, 0))
        self.packet_trace_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(options, text="Paket izleme / Packet trace", variable=self.packet_trace_var).pack(anchor="w", pady=(9, 1))
        self.os_details_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(options, text="Host ayrıntısı (-O)", variable=self.os_details_var).pack(anchor="w", pady=1)
        self.traceroute_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(options, text="Yol keşfi (--traceroute)", variable=self.traceroute_var).pack(anchor="w", pady=1)
        ttk.Label(form, text="EK NMAP SEÇENEKLERİ", style="PanelMuted.TLabel").grid(row=6, column=0, sticky="w", pady=(12, 0))
        self.advanced_options_var = tk.StringVar()
        ttk.Entry(form, textvariable=self.advanced_options_var).grid(row=6, column=1, columnspan=4, sticky="ew", padx=12, pady=(12, 0))
        for col, weight in ((0, 3), (1, 1), (2, 1)):
            form.columnconfigure(col, weight=weight)

        command_bar = ttk.Frame(outer, style="Panel.TFrame", padding=(10, 7))
        command_bar.pack(fill="x", pady=(0, 12))
        ttk.Label(command_bar, text="NMAP KOMUTU", style="PanelMuted.TLabel").pack(side="left", padx=(0, 9))
        self.command_preview_var = tk.StringVar()
        self.command_preview = ttk.Entry(command_bar, textvariable=self.command_preview_var, state="readonly")
        self.command_preview.pack(side="left", fill="x", expand=True)
        ttk.Button(command_bar, text="Komut geçmişi", command=self.open_command_history).pack(side="right", padx=(8, 0))
        for variable in (self.target_var, self.ports_var, self.profile_var, self.timing_var, self.nse_var, self.custom_script_var, self.packet_trace_var, self.os_details_var, self.traceroute_var, self.advanced_options_var):
            variable.trace_add("write", lambda *_args: self._refresh_command_preview())
        self.profile.bind("<<ComboboxSelected>>", self._profile_selected)

        summary = ttk.Frame(outer)
        summary.pack(fill="x", pady=(0, 13))
        self.summary = ttk.Label(summary, text="Hazır · Hedefini girerek başlayabilirsin", style="Muted.TLabel")
        self.summary.pack(side="left")
        self.progress = ttk.Progressbar(summary, mode="indeterminate", length=150)
        self.progress.pack(side="right")

        result_panel = ttk.Frame(outer, style="Panel.TFrame", padding=(14, 13, 14, 14))
        result_panel.pack(fill="both", expand=True)
        result_head = ttk.Frame(result_panel, style="Panel.TFrame")
        result_head.pack(fill="x", pady=(0, 10))
        ttk.Label(result_head, text="TARAMA SONUÇLARI", style="Section.TLabel").pack(side="left")
        ttk.Button(result_head, text="Birleştirilmiş envanter / topoloji", command=self.open_inventory).pack(side="right", padx=(8, 0))
        ttk.Button(result_head, text="◈  Örnek sonuçları gör", command=self.preview_example).pack(side="right")
        tabs = ttk.Notebook(result_panel)
        tabs.pack(fill="both", expand=True)
        readable = tk.Frame(tabs, bg=PANEL)
        raw = tk.Frame(tabs, bg=PANEL)
        hosts = ttk.Frame(tabs, style="Panel.TFrame", padding=10)
        tabs.add(readable, text="  ◈  Okunabilir sonuç  ")
        tabs.add(raw, text="  { }  Ham Nmap çıktısı  ")
        tabs.add(hosts, text="  Host detayları  ")
        nse = ttk.Frame(tabs, style="Panel.TFrame", padding=10)
        tabs.add(nse, text="  NSE sonuçları  ")
        self.result_tabs = tabs
        self.nse_frame = nse

        stats = tk.Frame(readable, bg=PANEL)
        stats.pack(fill="x", pady=(2, 13))
        self.stat_host = self._stat(stats, "HEDEF", "—")
        self.stat_open = self._stat(stats, "AÇIK PORT", "—")
        self.stat_time = self._stat(stats, "SÜRE", "—")
        for i in range(3):
            stats.columnconfigure(i, weight=1)

        table_frame = tk.Frame(readable, bg=PANEL)
        table_frame.pack(fill="both", expand=True)
        filter_bar = tk.Frame(readable, bg=PANEL)
        filter_bar.pack(fill="x", before=table_frame, pady=(0, 8))
        tk.Label(filter_bar, text="Sonuçlarda ara", bg=PANEL, fg=MUTED, font=(FONT, 9)).pack(side="left", padx=(0, 8))
        self.result_filter_var = tk.StringVar()
        ttk.Entry(filter_bar, textvariable=self.result_filter_var).pack(side="left", fill="x", expand=True)
        self.result_filter_var.trace_add("write", lambda *_: self._filter_result_rows())
        columns = ("host", "port", "state", "service", "version", "detail", "purpose")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        headings = (("host", "HEDEF", 155), ("port", "PORT / PROTOKOL", 112), ("state", "DURUM", 82), ("service", "SERVİS", 125), ("version", "SÜRÜM", 160), ("detail", "EK BİLGİ", 150), ("purpose", "NE İÇİN KULLANILIR?", 320))
        for key, title, width in headings:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=width, minwidth=80, anchor="w")
        self.tree.tag_configure("open", foreground=ACCENT)
        self.tree.tag_configure("closed", foreground=MUTED)
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        self.empty_label = tk.Label(readable, text="①  Hedefini yaz veya örnek bilgileri doldur\n②  Hızlı kontrol ya da servis tanımayı seç\n③  Taramayı başlat · Sonuçları burada incele\n\nİpucu: Yalnızca tarama iznin olan cihazları hedefle.", bg=PANEL, fg=MUTED, font=(FONT, 11), justify="left", padx=24, pady=20)
        self.empty_label.place(relx=.5, rely=.58, anchor="center")

        host_columns = ("address", "state", "ports", "mac", "vendor", "uptime", "os")
        self.host_tree = ttk.Treeview(hosts, columns=host_columns, show="headings")
        for key, title, width in (("address", "HOST / ADRES", 190), ("state", "DURUM", 90), ("ports", "AÇIK PORTLAR", 250), ("mac", "MAC", 150), ("vendor", "ÜRETİCİ", 190), ("uptime", "ÇALIŞMA SÜRESİ", 120), ("os", "İŞLETİM SİSTEMİ", 230)):
            self.host_tree.heading(key, text=title)
            self.host_tree.column(key, width=width, minwidth=90, anchor="w")
        host_scroll = ttk.Scrollbar(hosts, orient="vertical", command=self.host_tree.yview)
        self.host_tree.configure(yscrollcommand=host_scroll.set)
        self.host_tree.pack(side="left", fill="both", expand=True)
        host_scroll.pack(side="right", fill="y")

        self.nse_text = tk.Text(nse, bg="#0a1120", fg="#c8d5e8", insertbackground=TEXT, relief="flat", font=("DejaVu Sans Mono", 9), padx=14, pady=12, wrap="word", state="disabled")
        nse_scroll = ttk.Scrollbar(nse, orient="vertical", command=self.nse_text.yview)
        self.nse_text.configure(yscrollcommand=nse_scroll.set)
        self.nse_text.pack(side="left", fill="both", expand=True)
        nse_scroll.pack(side="right", fill="y")
        self.last_nse_findings: list[tuple[str, str, str, str]] = []

        raw_top = tk.Frame(raw, bg=PANEL)
        raw_top.pack(fill="x", pady=(0, 10))
        tk.Label(raw_top, text="Nmap'in terminal çıktısı", bg=PANEL, fg=MUTED, font=(FONT, 9)).pack(side="left")
        ttk.Button(raw_top, text="Çıktıyı kaydet", command=self.save_output).pack(side="right")
        self.raw_text = tk.Text(raw, bg="#0a1120", fg="#c8d5e8", insertbackground=TEXT, relief="flat", font=("DejaVu Sans Mono", 9), padx=14, pady=12, wrap="word", state="disabled")
        raw_scroll = ttk.Scrollbar(raw, orient="vertical", command=self.raw_text.yview)
        self.raw_text.configure(yscrollcommand=raw_scroll.set)
        self.raw_text.pack(side="left", fill="both", expand=True)
        raw_scroll.pack(side="right", fill="y")

        footer = ttk.Frame(outer)
        footer.pack(fill="x", pady=(12, 0))
        ttk.Label(footer, text="Nmap bilgisayarında çalışır  ·  Yalnızca izinli sistemleri tara", style="Muted.TLabel").pack(side="left")
        self.version_label = ttk.Label(footer, text="", style="Muted.TLabel")
        self.version_label.pack(side="right")

    def _scroll_home(self, event: tk.Event) -> str | None:
        canvas = getattr(self, "home_canvas", None)
        if canvas is None:
            return None
        x = event.x_root - canvas.winfo_rootx()
        y = event.y_root - canvas.winfo_rooty()
        if not (0 <= x <= canvas.winfo_width() and 0 <= y <= canvas.winfo_height()):
            return None
        under_pointer = self.winfo_containing(event.x_root, event.y_root)
        if under_pointer is not None:
            try:
                if under_pointer.winfo_class() in {"Text", "Treeview", "Listbox", "Scrollbar", "TScrollbar"}:
                    return None
                if under_pointer.winfo_class() == "Canvas" and under_pointer is not canvas:
                    return None
            except tk.TclError:
                pass
        if getattr(event, "num", None) == 4:
            step = -3
        elif getattr(event, "num", None) == 5:
            step = 3
        else:
            step = -int(event.delta / 120) if event.delta else 0
        if step:
            canvas.yview_scroll(step, "units")
            return "break"
        return None

    def _set_nse_results(self, findings: list[tuple[str, str, str, str]], pending: bool = False) -> None:
        self.last_nse_findings = findings
        if pending:
            content = self._ui_text("Tarama tamamlandığında NSE çıktısı burada görünecek.")
        elif findings:
            chunks = [f"{self._ui_text('NSE çıktısı')}: {len(findings)}\n"]
            for host, location, script_id, output in findings:
                chunks.append(f"[{host} · {location}] {script_id}\n{output or '(Nmap betik çıktısı boş)'}\n\n")
            content = "".join(chunks)
        else:
            content = self._ui_text("NSE betik çıktısı raporlanmadı. Bu, hedefin güvenli olduğunu kanıtlamaz; seçilen betikler bu host/portlarda uygulanabilir olmayabilir.")
        self.nse_text.configure(state="normal")
        self.nse_text.delete("1.0", "end")
        self.nse_text.insert("1.0", content)
        self.nse_text.configure(state="disabled")

    def _stat(self, parent: tk.Widget, label: str, value: str) -> tk.Label:
        frame = tk.Frame(parent, bg=PANEL_2, padx=13, pady=10)
        frame.pack(side="left", fill="x", expand=True, padx=(0, 8))
        tk.Label(frame, text=label, bg=PANEL_2, fg=MUTED, font=(FONT, 8, "bold")).pack(anchor="w")
        value_label = tk.Label(frame, text=value, bg=PANEL_2, fg=TEXT, font=(FONT, 13, "bold"))
        value_label.pack(anchor="w", pady=(3, 0))
        return value_label

    def _apply_language(self, root: tk.Misc | None = None) -> None:
        """Translate known interface labels; Nmap and IANA source text stays original."""
        root = root or self
        def visit(widget: tk.Misc) -> None:
            if isinstance(widget, (tk.Tk, tk.Toplevel)):
                try:
                    current_title = widget.title()
                    if not hasattr(widget, "_nexmap_original_title"):
                        widget._nexmap_original_title = current_title
                    original_title = widget._nexmap_original_title
                    translated_title = self._translate(original_title)
                    if current_title != translated_title:
                        widget.title(translated_title)
                except tk.TclError:
                    pass
            try:
                current = widget.cget("text")
                if not hasattr(widget, "_nexmap_original_text") and current:
                    widget._nexmap_original_text = current
                original = getattr(widget, "_nexmap_original_text", "")
                if original:
                    translated = self._translate(original)
                    if current != translated:
                        widget.configure(text=translated)
            except (tk.TclError, AttributeError):
                pass

            try:
                if widget.winfo_class() == "TNotebook":
                    for tab in widget.tabs():
                        current_tab = widget.tab(tab, "text")
                        originals = getattr(widget, "_nexmap_tab_text", {})
                        if tab not in originals:
                            originals[tab] = current_tab
                            widget._nexmap_tab_text = originals
                        original_tab = originals[tab]
                        translated_tab = self._translate(original_tab)
                        if current_tab != translated_tab:
                            widget.tab(tab, text=translated_tab)
                elif widget.winfo_class() == "Treeview":
                    for column in widget.cget("columns"):
                        originals = getattr(widget, "_nexmap_heading_text", {})
                        current_heading = widget.heading(column, "text")
                        if column not in originals:
                            originals[column] = current_heading
                            widget._nexmap_heading_text = originals
                        original_heading = originals[column]
                        translated_heading = self._translate(original_heading)
                        if current_heading != translated_heading:
                            widget.heading(column, text=translated_heading)
            except (tk.TclError, AttributeError):
                pass

            for child in widget.winfo_children():
                visit(child)

        visit(root)

    def _ui_text(self, text: str) -> str:
        return self._translate(text)

    def _set_text(self, widget: tk.Misc, turkish: str, english: str | None = None) -> None:
        widget._nexmap_original_text = turkish
        widget.configure(text=english if self.language_var.get() == "English" and english else self._ui_text(turkish))

    def _set_summary(self, turkish: str, english: str | None = None) -> None:
        self._set_text(self.summary, turkish, english)

    def _filter_result_rows(self) -> None:
        if not hasattr(self, "tree"):
            return
        query = self.result_filter_var.get().strip().casefold()
        for item in self.tree.get_children():
            self.tree.delete(item)
        for values, tags in getattr(self, "result_rows", []):
            if not query or query in " ".join(values).casefold():
                self.tree.insert("", "end", values=values, tags=tags)

    def cancel_scan(self) -> None:
        process = self.scan_process
        if process is not None and process.poll() is None:
            try:
                process.terminate()
                self._set_summary("Tarama durduruluyor…", "Stopping scan…")
            except OSError as exc:
                messagebox.showerror("Tarama durdurulamadı", str(exc))

    def _timing_level(self) -> int:
        match = re.search(r"T([0-5])", self.timing_var.get())
        return int(match.group(1)) if match else 4

    def _profile_base(self, profile: str | None = None) -> str:
        selected = profile or self.profile_var.get()
        if selected in self.custom_profiles:
            return str(self.custom_profiles[selected].get("base", "Regular scan"))
        for canonical, turkish in BUILTIN_PROFILES.items():
            if selected in (canonical, turkish):
                return canonical
        return "Regular scan"

    def _profile_display(self, canonical: str) -> str:
        return BUILTIN_PROFILES[canonical] if self.language_var.get() == "Türkçe" else canonical

    def _refresh_profile_labels(self) -> None:
        if not hasattr(self, "profile"):
            return
        selected = self.profile_var.get()
        canonical = self._profile_base(selected)
        values = tuple(self._profile_display(name) for name in BUILTIN_PROFILES) + tuple(self.custom_profiles)
        self.profile.configure(values=values)
        if selected not in self.custom_profiles:
            self.profile_var.set(self._profile_display(canonical))

    def _profile_selected(self, _event: object = None) -> None:
        name = self.profile_var.get()
        saved = self.custom_profiles.get(name)
        if saved:
            self.timing_var.set(str(saved.get("timing", "Aggressive (T4)")))
            self.nse_var.set(str(saved.get("nse", "Kapalı / Off")))
            self.custom_script_var.set(str(saved.get("custom_script", "")))
            self.packet_trace_var.set(bool(saved.get("packet_trace", False)))
            self.os_details_var.set(bool(saved.get("os_details", False)))
            self.traceroute_var.set(bool(saved.get("traceroute", False)))
            self.advanced_options_var.set(str(saved.get("advanced_options", "")))
        else:
            self.timing_var.set("Aggressive (T4)")
            self.nse_var.set("Kapalı / Off")
            self.custom_script_var.set("")
            self.packet_trace_var.set(False)
            self.os_details_var.set(False)
            self.traceroute_var.set(False)
            self.advanced_options_var.set("")
            if self._profile_base(name) in ("Intense scan", "Intense scan plus UDP", "Intense scan, all TCP ports"):
                self.traceroute_var.set(True)
        self._update_custom_script_state()

    def save_profile(self) -> None:
        base = self._profile_base()
        name = simpledialog.askstring("Profili kaydet", "Profil adı:", parent=self)
        if not name:
            return
        name = name.strip()
        if not re.fullmatch(r"[\w .()+·-]{2,40}", name, flags=re.UNICODE) or name in set(BUILTIN_PROFILES) | set(BUILTIN_PROFILES.values()):
            messagebox.showerror("Geçersiz profil adı", "2–40 karakter kullan; yerleşik profil adlarını kullanma.")
            return
        self.custom_profiles[name] = {
            "base": base,
            "timing": self.timing_var.get(),
            "nse": self.nse_var.get(),
            "custom_script": self.custom_script_var.get(),
            "packet_trace": self.packet_trace_var.get(),
            "os_details": self.os_details_var.get(),
            "traceroute": self.traceroute_var.get(),
            "advanced_options": self.advanced_options_var.get(),
        }
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            self.profile_file.write_text(json.dumps(self.custom_profiles, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError as exc:
            messagebox.showerror("Profil kaydedilemedi", str(exc))
            return
        self._refresh_profile_labels()
        self.profile_var.set(name)
        self._refresh_command_preview()
        messagebox.showinfo("Profil kaydedildi", f"{name} profili bu bilgisayara kaydedildi.")

    def _nse_script_value(self) -> str | None:
        scripts = {
            "Varsayılan": "default",
            "Güvenli": "safe",
            "Servis keşfi": "discovery",
            "Zafiyet taraması": "vuln",
        }
        choice = self.nse_var.get().split(" / ", 1)[0]
        if choice == "Özel betik":
            custom = self.custom_script_var.get().strip()
            if not custom or not re.fullmatch(r"[A-Za-z0-9_.,*-]+", custom) or ".." in custom:
                raise ValueError("Özel betik alanına betik adı veya virgülle ayrılmış adlar gir; yol ve ek komut yazma.")
            return custom
        return scripts.get(choice)

    def _extra_nmap_args(self) -> list[str]:
        raw = self.advanced_options_var.get().strip()
        if not raw:
            return []
        try:
            tokens = shlex.split(raw)
        except ValueError as exc:
            raise ValueError(f"Ek Nmap seçenekleri ayrıştırılamadı: {exc}") from exc
        if len(tokens) > 80:
            raise ValueError("Ek seçenek sayısı 80'i geçemez.")
        blocked_prefixes = ("-o", "-iL", "-iR", "--output", "--resume", "--append-output", "--exclude", "--script-args-file", "--datadir")
        takes_value = {"-p", "-g", "-D", "-e", "-S", "--source-port", "--min-rate", "--max-rate", "--scan-delay", "--max-scan-delay", "--max-retries", "--host-timeout", "--version-intensity", "--data-length", "--dns-servers", "--script-args", "--ttl", "--mtu", "--proxies", "--top-ports", "--port-ratio", "--scanflags", "--min-hostgroup", "--max-hostgroup", "--min-parallelism", "--max-parallelism", "--max-rtt-timeout", "--initial-rtt-timeout", "--min-rtt-timeout", "--max-os-tries", "--spoof-mac", "--data", "--data-string"}
        expects_value = False
        for token in tokens:
            if expects_value:
                if token.startswith("-"):
                    raise ValueError("Bir Nmap seçeneğinin değeri eksik veya geçersiz.")
                expects_value = False
                continue
            if token.startswith(blocked_prefixes) or token == "--script" or token.startswith("--script="):
                raise ValueError("Hedef listesi ve çıktı dosyası seçeneklerini bu alana yazma; bunları Nexmap yönetir.")
            if token.startswith("-"):
                option = token.split("=", 1)[0]
                expects_value = option in takes_value and "=" not in token
            else:
                raise ValueError("Yalnızca Nmap seçenekleri gir; hedefleri Hedef alanına yaz.")
        if expects_value:
            raise ValueError("Son Nmap seçeneğinin değeri eksik.")
        return tokens

    def _build_nmap_args(self, executable: str, target: str, ports: str, profile: str, xml_path: str | None = None) -> list[str]:
        base = self._profile_base(profile)
        args = [executable, "-n", f"-T{self._timing_level()}"]
        if base == "Ping scan":
            args.append("-sn")
        elif base == "Intense scan plus UDP":
            args += ["-sS", "-sU", "-A", "-v"]
        elif base in ("Intense scan", "Intense scan, all TCP ports"):
            args += ["-sT", "-A", "-v"]
        elif base == "Quick scan plus":
            args += ["-sT", "-sV", "-O"]
        elif base == "Quick scan":
            args.append("-sT")
        else:
            args += ["-sT", "-sV"]
        script = self._nse_script_value()
        if script and base == "Ping scan":
            raise ValueError("NSE betikleri için port taraması gerekir; Ping scan yerine bir TCP/UDP profil seç.")
        if script and "-sV" not in args and "-A" not in args:
            args.append("-sV")
        if script:
            args.append(f"--script={script}")
        if self.os_details_var.get() and "-A" not in args and "-O" not in args:
            args.append("-O")
        if self.packet_trace_var.get():
            args.append("--packet-trace")
        if self.traceroute_var.get() and "-A" not in args:
            args.append("--traceroute")
        args.extend(self._extra_nmap_args())
        if xml_path:
            args += ["-oX", xml_path, "-oN", "-"]
        if ports and base != "Ping scan":
            args += ["-p", ports]
        elif base == "Quick scan" or base == "Quick scan plus":
            args.append("-F")
        elif base == "Intense scan, all TCP ports":
            args.append("-p-")
        elif not ports and base != "Ping scan":
            args += ["--top-ports", "1000"]
        args.extend(re.split(r"[\s,]+", target.strip()))
        return args

    def _refresh_command_preview(self) -> None:
        if not hasattr(self, "command_preview_var"):
            return
        try:
            args = self._build_nmap_args("nmap", self.target_var.get().strip() or "<hedef>", self.ports_var.get().strip(), self.profile_var.get())
            self.command_preview_var.set(shlex.join(args))
        except ValueError as exc:
            self.command_preview_var.set(self._ui_text(str(exc)))

    def _update_custom_script_state(self) -> None:
        state = "normal" if self.nse_var.get().startswith("Özel betik") else "disabled"
        self.custom_script_entry.configure(state=state)
        self._refresh_command_preview()

    def _autocomplete_target(self, event: tk.Event) -> None:
        if event.keysym in ("BackSpace", "Delete", "Left", "Right", "Up", "Down", "Return", "Escape", "Tab"):
            return
        prefix = self.target_var.get().strip().casefold()
        if len(prefix) < 2:
            return
        match = next((item for item in self.target_entry.cget("values") if item.casefold().startswith(prefix)), None)
        if match and match.casefold() != prefix:
            self.target_var.set(match)
            self.target_entry.icursor(len(prefix))
            self.target_entry.selection_range(len(prefix), tk.END)

    def _remember_command(self, target: str, ports: str, profile: str, args: list[str]) -> None:
        command = {
            "target": target,
            "ports": ports,
            "profile": profile,
            "timing": self.timing_var.get(),
            "nse": self.nse_var.get(),
            "custom_script": self.custom_script_var.get(),
            "packet_trace": self.packet_trace_var.get(),
            "os_details": self.os_details_var.get(),
            "traceroute": self.traceroute_var.get(),
            "advanced_options": self.advanced_options_var.get(),
            "command": shlex.join(args),
            "when": datetime.now().strftime("%H:%M:%S"),
        }
        self.command_history.insert(0, command)
        self.command_history = self.command_history[:20]
        prior_targets = list(self.target_entry.cget("values"))
        if target not in prior_targets:
            self.target_entry.configure(values=(target, *prior_targets[:19]))

    def open_command_history(self) -> None:
        history = tk.Toplevel(self)
        history.title("Nexmap · Komut geçmişi")
        history.geometry("850x460")
        history.configure(bg=BG)
        frame = ttk.Frame(history, padding=18)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="KOMUT GEÇMİŞİ", style="Accent.TLabel").pack(anchor="w")
        ttk.Label(frame, text="Önceki tarama ayarlarını seçip yeniden forma yükle.", style="Title.TLabel").pack(anchor="w", pady=(3, 12))
        list_frame = ttk.Frame(frame, style="Panel.TFrame", padding=8)
        list_frame.pack(fill="both", expand=True)
        items = tk.Listbox(list_frame, bg="#0a1120", fg=TEXT, selectbackground="#1e3b4b", relief="flat", font=("DejaVu Sans Mono", 9))
        scroll = ttk.Scrollbar(list_frame, orient="vertical", command=items.yview)
        items.configure(yscrollcommand=scroll.set)
        items.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        for item in self.command_history:
            items.insert("end", f"{item['when']}  {item['command']}")

        def recall(_event: object = None) -> None:
            selection = items.curselection()
            if not selection:
                return
            item = self.command_history[selection[0]]
            self.target_var.set(str(item["target"]))
            self.ports_var.set(str(item["ports"]))
            self.profile_var.set(str(item["profile"]))
            self.timing_var.set(str(item["timing"]))
            self.nse_var.set(str(item["nse"]))
            self.custom_script_var.set(str(item["custom_script"]))
            self.packet_trace_var.set(bool(item["packet_trace"]))
            self.os_details_var.set(bool(item["os_details"]))
            self.traceroute_var.set(bool(item.get("traceroute", False)))
            self.advanced_options_var.set(str(item.get("advanced_options", "")))
            self._update_custom_script_state()
            self._refresh_command_preview()
            history.destroy()

        items.bind("<Double-Button-1>", recall)
        ttk.Button(frame, text="Seçili ayarları forma yükle", command=recall).pack(anchor="e", pady=(10, 0))
        self._apply_language(history)

    def open_inventory(self) -> None:
        if not self.inventory:
            messagebox.showinfo("Envanter boş", "Önce bir veya daha fazla izinli hedefi tara. Envanter bu uygulama oturumu boyunca birleştirilir.")
            return
        window = tk.Toplevel(self)
        window.title("Nexmap · Birleşik envanter ve topoloji")
        window.geometry("1180x760")
        window.minsize(900, 620)
        window.configure(bg=BG)
        body = ttk.Frame(window, padding=18)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="TARAMA BİRLEŞTİRME", style="Accent.TLabel").pack(anchor="w")
        ttk.Label(body, text="Oturum envanteri ve ağ görünümü", style="Title.TLabel").pack(anchor="w", pady=(3, 12))
        notebook = ttk.Notebook(body)
        notebook.pack(fill="both", expand=True)
        inventory_tab = ttk.Frame(notebook, style="Panel.TFrame", padding=10)
        topology_tab = ttk.Frame(notebook, style="Panel.TFrame", padding=10)
        notebook.add(inventory_tab, text="  Birleştirilmiş envanter  ")
        notebook.add(topology_tab, text="  Topoloji görünümü  ")

        columns = ("host", "subnet", "state", "ports", "mac", "vendor", "uptime", "sequence")
        tree = ttk.Treeview(inventory_tab, columns=columns, show="headings", selectmode="browse")
        headings = (("host", "HOST", 150), ("subnet", "ALT AĞ", 140), ("state", "DURUM", 85), ("ports", "AÇIK PORTLAR", 190), ("mac", "MAC", 150), ("vendor", "ÜRETİCİ", 180), ("uptime", "ÇALIŞMA SÜRESİ", 125), ("sequence", "TCP DİZİ ANALİZİ", 180))
        for column, label, width in headings:
            tree.heading(column, text=label)
            tree.column(column, width=width, minwidth=75, anchor="w")
        tree_scroll = ttk.Scrollbar(inventory_tab, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=tree_scroll.set)
        tree.pack(side="left", fill="both", expand=True)
        tree_scroll.pack(side="right", fill="y")
        host_detail = tk.Text(inventory_tab, height=5, bg="#0a1120", fg=TEXT, relief="flat", font=(FONT, 9), padx=10, pady=8, wrap="word", state="disabled")
        host_detail.pack(fill="x", pady=(8, 0))

        records = list(self.inventory.values())

        def subnet_for(address: str) -> str:
            try:
                ip = ipaddress.ip_address(address)
                prefix = 24 if ip.version == 4 else 64
                return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))
            except ValueError:
                return "Bilinmiyor"

        def record_fields(record: dict[str, object]) -> tuple[str, ...]:
            ports = record.get("ports", {})
            open_ports = [item for item in ports.values() if item.get("state") == "open"] if isinstance(ports, dict) else []
            port_names = ", ".join(f"{item['port']}/{item['protocol']}" for item in open_ports) or "—"
            seq = record.get("tcp_sequence") or "—"
            return (
                str(record.get("address") or record.get("target") or "—"),
                subnet_for(str(record.get("address", ""))),
                str(record.get("state", "bilinmiyor")),
                port_names,
                str(record.get("mac", "—")),
                str(record.get("vendor", "—")),
                str(record.get("uptime", "—")),
                str(seq),
            )

        for index, record in enumerate(records):
            tree.insert("", "end", iid=str(index), values=record_fields(record))

        def show_host_detail(_event: object = None) -> None:
            selected = tree.selection()
            if not selected:
                return
            record = records[int(selected[0])]
            host_detail.configure(state="normal")
            host_detail.delete("1.0", "end")
            route = " → ".join(record.get("traceroute", [])) or "Traceroute istenmedi/raporlanmadı"
            host_detail.insert("end", f"Hedef: {record.get('target', '—')}\nAdres: {record.get('address', '—')} · Durum: {record.get('state', '—')} · OS: {record.get('os', '—')}\nMAC/üretici: {record.get('mac', '—')} / {record.get('vendor', '—')} · Uptime: {record.get('uptime', '—')}\nTCP dizi analizi: {record.get('tcp_sequence', 'Nmap raporlamadı')}\nİzlenen yol: {route}")
            host_detail.configure(state="disabled")

        tree.bind("<<TreeviewSelect>>", show_host_detail)

        controls = ttk.Frame(topology_tab, style="Panel.TFrame")
        controls.pack(fill="x", pady=(0, 9))
        ttk.Label(controls, text="Grupla", style="PanelMuted.TLabel").pack(side="left", padx=(8, 5))
        grouping_var = tk.StringVar(value="Alt ağa göre")
        grouping = ttk.Combobox(controls, textvariable=grouping_var, state="readonly", values=("Alt ağa göre", "Host'a göre"), width=16)
        grouping.pack(side="left", padx=(0, 12), pady=8)
        ttk.Label(controls, text="Alt ağ filtresi", style="PanelMuted.TLabel").pack(side="left", padx=(0, 5))
        subnet_var = tk.StringVar()
        subnet_entry = ttk.Entry(controls, textvariable=subnet_var, width=20)
        subnet_entry.pack(side="left", padx=(0, 12), pady=8)
        ttk.Label(controls, text="Fisheye odak", style="PanelMuted.TLabel").pack(side="left", padx=(0, 5))
        focus_var = tk.StringVar(value=str(records[0].get("address") or records[0].get("target")))
        focus_box = ttk.Combobox(controls, textvariable=focus_var, state="readonly", values=tuple(str(r.get("address") or r.get("target")) for r in records), width=20)
        focus_box.pack(side="left", padx=(0, 12), pady=8)
        zoom_var = tk.DoubleVar(value=1.6)
        zoom = ttk.Scale(controls, from_=1.0, to=3.0, variable=zoom_var, orient="horizontal", length=140)
        zoom.pack(side="left", padx=4, pady=8)
        canvas = tk.Canvas(topology_tab, bg="#0a1120", highlightthickness=0)
        canvas.pack(fill="both", expand=True)
        topology_status = ttk.Label(topology_tab, text="Alt ağ gruplaması IP adreslerinden yaklaşık olarak çıkarılır; çizgiler gerçek yönlendirme bağlantısı değildir.", style="PanelMuted.TLabel")
        topology_status.pack(anchor="w", pady=(8, 0))

        def draw_topology(_event: object = None) -> None:
            canvas.delete("all")
            visible = records
            subnet_filter = subnet_var.get().strip()
            if subnet_filter:
                try:
                    network = ipaddress.ip_network(subnet_filter, strict=False)
                    visible = [record for record in records if _record_in_network(record, network)]
                except ValueError:
                    topology_status.configure(text="Alt ağ filtresi CIDR biçiminde olmalı; örnek: 192.168.1.0/24")
                    return
            topology_status.configure(text=f"{len(visible)} host · Alt ağ grupları IP öneklerinden türetilmiştir; ağ bağlantıları ölçülmez.")
            if not visible:
                canvas.create_text(400, 180, text="Bu filtrede kayıtlı host yok", fill=MUTED, font=(FONT, 12))
                return
            groups: dict[str, list[dict[str, object]]] = {}
            for record in visible:
                key = subnet_for(str(record.get("address", ""))) if grouping_var.get() == "Alt ağa göre" else str(record.get("address") or record.get("target"))
                groups.setdefault(key, []).append(record)
            items = list(groups.items())
            width = max(canvas.winfo_width(), 650)
            height = max(canvas.winfo_height(), 420)
            center_x, center_y = width / 2, height / 2
            focus = focus_var.get()
            focus_group = next((index for index, (_, members) in enumerate(items) if any(focus in (str(m.get("address")), str(m.get("target"))) for m in members)), 0)
            radius = min(width, height) * 0.33 / max(1.0, zoom_var.get())
            positions: list[tuple[float, float]] = []
            for index in range(len(items)):
                angle = (2 * 3.141592653589793 * index / max(1, len(items))) - 3.141592653589793 / 2
                positions.append((center_x + radius * __import__("math").cos(angle), center_y + radius * __import__("math").sin(angle)))
            focus_x, focus_y = positions[focus_group]
            canvas.create_oval(focus_x - 40, focus_y - 40, focus_x + 40, focus_y + 40, outline=ACCENT, width=2)
            for index, (name, members) in enumerate(items):
                x, y = positions[index]
                if index != focus_group:
                    canvas.create_line(focus_x, focus_y, x, y, fill="#314361", width=1)
                open_count = sum(1 for member in members for port in member.get("ports", {}).values() if port.get("state") == "open")
                node_radius = (27 if index == focus_group else 20) * (zoom_var.get() if index == focus_group else 1.0)
                node_radius = min(node_radius, 54)
                color = ACCENT if index == focus_group else BLUE
                canvas.create_oval(x-node_radius, y-node_radius, x+node_radius, y+node_radius, fill=PANEL_2, outline=color, width=2)
                canvas.create_text(x, y-3, text=str(len(members)) if grouping_var.get() == "Alt ağa göre" else str(open_count), fill=TEXT, font=(FONT, 10, "bold"))
                caption = f"{name} · {len(members)} host" if grouping_var.get() == "Alt ağa göre" else name
                canvas.create_text(x, y+node_radius+13, text=caption, fill=MUTED, font=(FONT, 8), width=190)
            canvas.create_text(18, 18, anchor="nw", text="Daire: host sayısı (alt ağ) veya açık port sayısı (host)", fill=MUTED, font=(FONT, 8))

        def _record_in_network(record: dict[str, object], network: object) -> bool:
            try:
                return ipaddress.ip_address(str(record.get("address", ""))) in network
            except ValueError:
                return False

        for control in (grouping, focus_box):
            control.bind("<<ComboboxSelected>>", draw_topology)
        subnet_var.trace_add("write", draw_topology)
        zoom_var.trace_add("write", draw_topology)
        canvas.bind("<Configure>", draw_topology)
        window.bind("<<NotebookTabChanged>>", draw_topology)
        self._apply_language(window)

    def fill_example(self) -> None:
        self.target_var.set("192.168.1.1")
        self.ports_var.set("22,80,443")
        self.profile_var.set(self._profile_display("Regular scan"))
        self.target_entry.focus_set()
        self._set_summary("Örnek hazır · Bu adres çoğu ev ağında modem/router olabilir; kendi ağında doğru hedefi kullan.", "Example ready · This may be a router address on some home networks; use the correct target for your network.")

    def show_guide(self) -> None:
        guide = tk.Toplevel(self)
        guide.title("Nexmap · Kullanım rehberi")
        guide.configure(bg=BG)
        guide.resizable(False, False)
        guide.transient(self)
        guide.grab_set()
        body = tk.Frame(guide, bg=BG, padx=25, pady=23)
        body.pack(fill="both", expand=True)
        tk.Label(body, text="NEXMAP  /  HIZLI REHBER", bg=BG, fg=ACCENT, font=(FONT, 9, "bold")).pack(anchor="w")
        tk.Label(body, text="İlk taramanı yap", bg=BG, fg=TEXT, font=(FONT, 21, "bold")).pack(anchor="w", pady=(4, 14))
        steps = (
            ("01", "Hedefi yaz", "İzinli IP, alan adı veya CIDR ağını gir; birden fazla hedefi virgülle ayır."),
            ("02", "Portları seç", "Örnek: 22,80,443. Boş bırakırsan en yaygın 1.000 TCP portu taranır."),
            ("03", "Profili seç ve tara", "Regular, Quick, Intense veya diğer profillerden birini seç; Nmap komutunu başlamadan önce kontrol et."),
            ("04", "Sonucu incele", "Okunabilir sonuç sekmesinde açık portları gör. Ham Nmap çıktısı sekmesinden ayrıntıyı inceleyip kaydet."),
        )
        for number, title, description in steps:
            card = tk.Frame(body, bg=PANEL, padx=13, pady=10)
            card.pack(fill="x", pady=4)
            tk.Label(card, text=number, bg=PANEL, fg=ACCENT, font=(FONT, 10, "bold"), width=3).pack(side="left", anchor="n")
            copy = tk.Frame(card, bg=PANEL)
            copy.pack(side="left", fill="x", expand=True)
            tk.Label(copy, text=title, bg=PANEL, fg=TEXT, font=(FONT, 10, "bold")).pack(anchor="w")
            tk.Label(copy, text=description, bg=PANEL, fg=MUTED, font=(FONT, 9), wraplength=410, justify="left").pack(anchor="w", pady=(3, 0))
        tk.Label(body, text="Örnek: 192.168.1.1  ·  Portlar: 22,80,443  ·  Regular scan", bg=BG, fg=BLUE, font=(FONT, 9, "bold")).pack(anchor="w", pady=(10, 14))
        buttons = tk.Frame(body, bg=BG)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Örneği forma doldur", command=lambda: (self.fill_example(), guide.destroy())).pack(side="left")
        ttk.Button(buttons, text="Kapat", command=guide.destroy).pack(side="right")
        self._apply_language(guide)

    def _catalog_record(self, port: int) -> tuple[str, str, str]:
        english = self.language_var.get() != "Türkçe"
        assignments = self.port_registry.get(port, [])
        services = list(dict.fromkeys(name for name, _ in assignments if name))
        descriptions = list(dict.fromkeys(description for _, description in assignments if description and description.casefold() != "unassigned"))
        service_text = ", ".join(services) if services else "IANA'da atanmamış / özel kullanım"
        registry_text = "; ".join(descriptions) if descriptions else "IANA'da bu TCP portu için kayıtlı bir hizmet açıklaması yok."
        common = COMMON_PORT_PURPOSES.get(port)
        if common:
            purpose = COMMON_PORT_PURPOSES_EN.get(port, common[1]) if english else common[1]
        elif descriptions:
            purpose = f"Registered service: {service_text}. {registry_text} This assignment does not prove that this service is running on the port." if english else f"Kayıtlı hizmet: {service_text}. {registry_text} Bu atama portta kesin olarak bu hizmetin çalıştığını kanıtlamaz."
        elif 49152 <= port <= 65535:
            purpose = "Dynamic/private range. Commonly used for temporary client connections; applications may also choose these ports for servers." if english else "Dinamik/özel port aralığı. Genellikle istemci bağlantıları için geçici port olarak kullanılır; uygulamalar sunucu portu olarak da seçebilir."
        else:
            purpose = "No standard TCP service is assigned. An application may use this port for a custom purpose, or it may be unused." if english else "Bu TCP portunun sabit bir standart işlevi yok. Bir uygulama özel amaçla kullanabilir veya port boş olabilir."
        return service_text, registry_text, purpose

    def _scan_port_purpose(self, port: int, detected_service: str) -> str:
        english = self.language_var.get() != "Türkçe"
        common = COMMON_PORT_PURPOSES.get(port)
        if common:
            return COMMON_PORT_PURPOSES_EN.get(port, common[1]) if english else common[1]
        assignments = self.port_registry.get(port, [])
        descriptions = list(dict.fromkeys(description for _, description in assignments if description and description.casefold() != "unassigned"))
        if detected_service and detected_service.casefold() != "unknown":
            if descriptions:
                return f"Nmap identified {detected_service}. IANA registry: {descriptions[0]}. Assignment alone does not prove the service." if english else f"Nmap {detected_service} hizmetini tanıdı. IANA kaydı: {descriptions[0]}. Atama tek başına servisi kanıtlamaz."
            return f"Nmap identified {detected_service}. The port number alone does not prove the service." if english else f"Nmap {detected_service} hizmetini tanıdı. Port numarası tek başına servisi kanıtlamaz."
        if descriptions:
            return f"IANA registry: {descriptions[0]}. The actual service may differ." if english else f"IANA kaydı: {descriptions[0]}. Gerçek servis farklı olabilir."
        return port_purpose(port, detected_service, self.language_var.get())

    def open_port_catalog(self) -> None:
        catalog = tk.Toplevel(self)
        catalog.title("Nexmap · TCP port kataloğu")
        catalog.geometry("1120x760")
        catalog.minsize(900, 600)
        catalog.configure(bg=BG)
        catalog.transient(self)

        outer = ttk.Frame(catalog, padding=20)
        outer.pack(fill="both", expand=True)
        header = ttk.Frame(outer)
        header.pack(fill="x", pady=(0, 7))
        ttk.Label(header, text="TCP PORT KATALOĞU", style="Accent.TLabel").pack(anchor="w")
        ttk.Label(header, text="0–65.535 arasındaki 65.536 TCP portunun tamamı", style="Title.TLabel").pack(anchor="w", pady=(2, 0))
        ttk.Label(outer, text="Tüm TCP portları tek listede gösterilir; dikey kaydır veya port, servis adı ve açıklama ara. Kayıtlı port numarası çalışan servisi tek başına kanıtlamaz.", style="Muted.TLabel").pack(anchor="w", pady=(0, 13))

        search_row = ttk.Frame(outer, style="Panel.TFrame", padding=12)
        search_row.pack(fill="x", pady=(0, 10))
        search_var = tk.StringVar()
        search_entry = ttk.Entry(search_row, textvariable=search_var)
        search_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))
        status = ttk.Label(search_row, text="TCP 0–65.535", style="PanelMuted.TLabel")
        status.pack(side="right")

        table_panel = ttk.Frame(outer, style="Panel.TFrame", padding=10)
        table_panel.pack(fill="both", expand=True)
        table_frame = ttk.Frame(table_panel, style="Panel.TFrame")
        table_frame.pack(fill="both", expand=True)
        columns = ("port", "service", "registry", "purpose")
        table = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")
        for column, title, width in (
            ("port", "TCP PORT", 95),
            ("service", "SERVİS / ATAMA", 210),
            ("registry", "IANA KAYDI", 300),
            ("purpose", "NE İŞE YARAR?", 450),
        ):
            table.heading(column, text=title)
            table.column(column, width=width, minwidth=80, anchor="w")
        table_scroll = ttk.Scrollbar(table_frame, orient="vertical", command=table.yview)
        table_xscroll = ttk.Scrollbar(table_panel, orient="horizontal", command=table.xview)
        table.configure(yscrollcommand=table_scroll.set, xscrollcommand=table_xscroll.set)
        table.pack(side="left", fill="both", expand=True)
        table_scroll.pack(side="right", fill="y")
        table_xscroll.pack(fill="x", pady=(0, 3))
        ttk.Label(table_panel, text="Açıklama detayı · Bir satır seç", style="PanelMuted.TLabel").pack(anchor="w", pady=(9, 4))
        details = tk.Text(table_panel, height=5, bg="#0a1120", fg=TEXT, insertbackground=TEXT, relief="flat", font=(FONT, 9), padx=10, pady=8, wrap="word", state="disabled")
        details.pack(fill="x")

        search_state = {"after_id": None, "generation": 0, "render_after": None}
        all_records = [(port, *self._catalog_record(port)) for port in range(65536)]

        def filter_ports(query: str) -> list[int] | None:
            cleaned = query.strip().casefold()
            if not cleaned:
                return None
            if cleaned.isdigit():
                number = int(cleaned)
                return [number] if 0 <= number <= 65535 else []
            range_match = re.fullmatch(r"(\d+)\s*-\s*(\d+)", cleaned)
            if range_match:
                first, last = int(range_match.group(1)), int(range_match.group(2))
                if 0 <= first <= last <= 65535:
                    return list(range(first, last + 1))
                return []
            return [number for number, service, registry, purpose in all_records
                    if cleaned in service.casefold() or cleaned in registry.casefold() or cleaned in purpose.casefold()]

        def render_page() -> None:
            search_state["generation"] += 1
            generation = search_state["generation"]
            if search_state["render_after"] is not None:
                catalog.after_cancel(search_state["render_after"])
                search_state["render_after"] = None
            query = search_var.get()
            selected_rows = filter_ports(query)
            for item in table.get_children():
                table.delete(item)
            rows = all_records if selected_rows is None else [all_records[number] for number in selected_rows]
            status.configure(text=f"{len(rows):,} TCP portu yükleniyor…")
            details.configure(state="normal")
            details.delete("1.0", "end")
            details.insert("end", "Bir port satırına tıklayarak açıklamanın tamamını gör.")
            details.configure(state="disabled")

            def insert_batch(offset: int = 0) -> None:
                if generation != search_state["generation"] or not catalog.winfo_exists():
                    return
                batch = rows[offset:offset + 300]
                for number, service_text, registry_text, purpose_text in batch:
                    table.insert("", "end", iid=str(number), values=(number, service_text, registry_text, purpose_text))
                done = offset + len(batch)
                status.configure(text=f"{done:,} / {len(rows):,} TCP portu" if done < len(rows) else f"{len(rows):,} TCP portu gösteriliyor")
                if done < len(rows):
                    search_state["render_after"] = catalog.after(1, lambda: insert_batch(done))
                else:
                    search_state["render_after"] = None
            insert_batch()

        def delayed_render() -> None:
            search_state["after_id"] = None
            render_page()

        def on_search(*_args: object) -> None:
            if search_state["after_id"] is not None:
                catalog.after_cancel(search_state["after_id"])
            search_state["after_id"] = catalog.after(250, delayed_render)

        def show_detail(_event: object = None) -> None:
            selected = table.selection()
            if not selected:
                return
            values = table.item(selected[0], "values")
            details.configure(state="normal")
            details.delete("1.0", "end")
            details.insert("end", f"TCP/{values[0]} · {values[1]}\nIANA kaydı: {values[2]}\nKullanım: {values[3]}")
            details.configure(state="disabled")

        table.bind("<<TreeviewSelect>>", show_detail)
        search_var.trace_add("write", on_search)
        render_page()
        search_entry.focus_set()

    def preview_example(self) -> None:
        if self.running:
            return
        self.is_demo = True
        self.last_target = "192.168.1.20"
        self.stat_host.configure(text="192.168.1.20 · DEMO")
        self.stat_open.configure(text="3")
        self.stat_time.configure(text="00:04")
        examples = (
            ("192.168.1.20", "22/tcp", "open", "ssh", "OpenSSH 9.6", "Ubuntu Linux", self._scan_port_purpose(22, "ssh")),
            ("192.168.1.20", "80/tcp", "open", "http", "nginx 1.24", "Web servisi", self._scan_port_purpose(80, "http")),
            ("192.168.1.20", "443/tcp", "open", "https", "nginx 1.24", "TLS etkin", self._scan_port_purpose(443, "https")),
        )
        for row in self.tree.get_children():
            self.tree.delete(row)
        self.result_rows = [(tuple(str(value) for value in row), ("open",)) for row in examples]
        self._filter_result_rows()
        for item in self.host_tree.get_children():
            self.host_tree.delete(item)
        self.host_tree.insert("", "end", values=("192.168.1.20", "up", "22/tcp, 80/tcp, 443/tcp", "DEMO", "Sample host", "—", "Ubuntu Linux (sample)"))
        self.empty_label.place_forget()
        self._set_summary("ÖRNEK GÖRÜNÜM · Bu satırlar deneme verisidir, gerçek tarama yapılmadı.", "DEMO VIEW · These sample rows are fictional; no real scan was run.")
        demo_raw = (
            "NEXMAP ÖRNEK GÖRÜNÜMÜ — GERÇEK TARAMA DEĞİL\n"
            "Hedef: 192.168.1.20\n\n"
            "PORT    STATE SERVICE  VERSION\n"
            "22/tcp  open  ssh      OpenSSH 9.6 (Ubuntu Linux)\n"
            "80/tcp  open  http     nginx 1.24 (Web servisi)\n"
            "443/tcp open  https    nginx 1.24 (TLS etkin)\n\n"
            "Bu örnek, Nexmap'ın sonuç ekranını tanıtmak için oluşturulmuştur.\n"
        )
        self.last_raw = demo_raw
        self.last_xml = ""
        self._set_raw(demo_raw)
        self._set_nse_results([])

    def _check_nmap(self) -> None:
        path = shutil.which("nmap")
        if not path:
            self._set_text(self.nmap_badge, "●  Nmap bulunamadı", "●  Nmap not found")
            self._set_text(self.version_label, "Nmap gerekli · README'ye bakın", "Nmap required · See README")
            self.nmap_badge.configure(foreground="#ffb36d")
            return
        try:
            version = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=4).stdout.splitlines()[0]
        except Exception:
            version = "Nmap bulundu"
        self._set_text(self.nmap_badge, "●  Nmap hazır", "●  Nmap ready")
        self.nmap_badge.configure(foreground=ACCENT)
        self._set_text(self.version_label, version, version)

    def start_scan(self) -> None:
        if self.running:
            return
        target = self.target_var.get().strip()
        ports = self.ports_var.get().strip()
        if not valid_target(target):
            messagebox.showerror(self._ui_text("Geçersiz hedef"), self._ui_text("IP, CIDR ağ adresi veya alan adlarını virgülle/boşlukla ayırın; en fazla 256 hedef girin."))
            self.target_entry.focus_set()
            return
        if not valid_ports(ports):
            messagebox.showerror(self._ui_text("Geçersiz portlar"), self._ui_text("Örnek: 22,80,443 veya 1-1024,8080. Portlar 1–65535 arasında olmalı."))
            self.ports_entry.focus_set()
            return
        try:
            script = self._nse_script_value()
        except ValueError as exc:
            messagebox.showerror(self._ui_text("NSE betiği"), self._ui_text(str(exc)))
            self.custom_script_entry.focus_set()
            return
        if script and self._profile_base() == "Ping scan":
            messagebox.showerror(self._ui_text("NSE betiği"), self._ui_text("NSE betikleri için port taraması gerekir; Ping scan yerine bir TCP/UDP profil seç."))
            return
        try:
            self._extra_nmap_args()
        except ValueError as exc:
            messagebox.showerror(self._ui_text("Nmap seçenekleri"), self._ui_text(str(exc)))
            return
        if script == "vuln" and not messagebox.askyesno(self._ui_text("Zafiyet betikleri"), self._ui_text("NSE zafiyet betikleri hedefe ek test istekleri gönderir. Yalnızca tarama iznin olan hedeflerde kullan. Devam edilsin mi?")):
            return
        if self.os_details_var.get() and not messagebox.askyesno(self._ui_text("Host ayrıntıları"), self._ui_text("-O işletim sistemi ve TCP/IP dizi analizi için ek, etkin problar gönderir ve yükseltilmiş ağ yetkisi gerektirebilir. Devam edilsin mi?")):
            return
        base_profile = self._profile_base()
        if base_profile in ("Intense scan", "Intense scan plus UDP", "Intense scan, all TCP ports") and not messagebox.askyesno("Yoğun tarama profili", "Bu profil servis/işletim sistemi algılama ve NSE probları gönderir; bazı seçenekler yükseltilmiş yetki ister. Yalnızca izinli hedeflerde kullan. Devam edilsin mi?"):
            return
        executable = shutil.which("nmap")
        if not executable:
            messagebox.showerror(self._ui_text("Nmap bulunamadı"), self._ui_text("Önce dağıtımınızın paket yöneticisiyle Nmap'i yükleyin. Kurulum adımları README'de."))
            return
        self.running = True
        self.is_demo = False
        self.last_target = target
        with tempfile.NamedTemporaryFile(prefix="nexmap-", suffix=".xml", delete=False) as tmp:
            xml_path = tmp.name
        args = self._build_nmap_args(executable, target, ports, self.profile_var.get(), xml_path)
        preview_args = [arg for arg in args if arg not in ("-oX", xml_path, "-oN", "-")]
        self.last_command = preview_args
        self._remember_command(target, ports, self.profile_var.get(), preview_args)
        self._refresh_command_preview()
        self.scan_button.configure(state="disabled")
        self.cancel_button.configure(state="normal")
        self.progress.start(10)
        self._set_summary(f"{target} taranıyor…", f"Scanning {target}…")
        self.empty_label.place_forget()
        self._set_raw(f"Nexmap · {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\nHedef: {target}\nKomut: {shlex.join(preview_args)}\nTarama devam ediyor…\n")
        self._set_nse_results([], pending=True)
        if script or "-A" in args:
            self.result_tabs.select(self.nse_frame)
        for row in self.tree.get_children():
            self.tree.delete(row)
        self.result_rows = []
        for row in self.host_tree.get_children():
            self.host_tree.delete(row)
        started = datetime.now()
        threading.Thread(target=self._scan_worker, args=(args, xml_path, target, started), daemon=True).start()

    def _scan_worker(self, args: list[str], xml_path: str, target: str, started: datetime) -> None:
        try:
            proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)
            self.scan_process = proc
            lines = []
            assert proc.stdout is not None
            for line in proc.stdout:
                lines.append(line)
                self.events.put(("line", line))
            code = proc.wait()
            raw_output = "".join(lines)
            xml_text = Path(xml_path).read_text(encoding="utf-8", errors="replace") if os.path.exists(xml_path) else ""
            self.events.put(("done", code, target, raw_output, xml_text, started, ""))
        except Exception as exc:
            self.events.put(("done", 1, target, "", "", started, str(exc)))
        finally:
            self.scan_process = None
            try:
                os.unlink(xml_path)
            except OSError:
                pass

    def _process_events(self) -> None:
        try:
            while True:
                event = self.events.get_nowait()
                if event[0] == "line":
                    self._append_raw(event[1])
                elif event[0] == "done":
                    _, code, target, raw_output, xml_text, started, error = event
                    self._finish_scan(code, target, raw_output, xml_text, started, error)
        except queue.Empty:
            pass
        self.after(100, self._process_events)

    def _archive_scan(self, target: str, xml_text: str) -> None:
        if not xml_text.strip():
            return
        try:
            self.scan_archive.mkdir(parents=True, exist_ok=True)
            safe_target = re.sub(r"[^A-Za-z0-9_.-]+", "_", target)[:48] or "scan"
            name = f"{datetime.now().strftime('%Y%m%d-%H%M%S')}_{safe_target}.xml"
            (self.scan_archive / name).write_text(xml_text, encoding="utf-8")
        except OSError:
            return

    def open_scan_file(self) -> None:
        path = filedialog.askopenfilename(title="Nmap XML taraması aç", filetypes=(("Nmap XML", "*.xml"), ("Tüm dosyalar", "*.*")))
        if not path:
            return
        try:
            xml_text = Path(path).read_text(encoding="utf-8", errors="replace")
            ET.fromstring(xml_text)
        except (OSError, ET.ParseError) as exc:
            messagebox.showerror("Tarama açılamadı", str(exc))
            return
        self.is_demo = False
        self.last_target = Path(path).stem
        self._finish_scan(0, Path(path).stem, "", xml_text, datetime.now(), "", archive=False)
        self._set_summary(f"XML taraması açıldı · {Path(path).name}", f"Opened scan XML · {Path(path).name}")

    def open_scan_history(self) -> None:
        self.scan_archive.mkdir(parents=True, exist_ok=True)
        paths = sorted(self.scan_archive.glob("*.xml"), reverse=True)
        if not paths:
            messagebox.showinfo("Tarama geçmişi", "Henüz arşivlenmiş tarama yok.")
            return
        window = tk.Toplevel(self)
        window.title("Nexmap · Tarama arşivi")
        window.geometry("760x460")
        window.configure(bg=BG)
        frame = ttk.Frame(window, padding=16)
        frame.pack(fill="both", expand=True)
        listing = tk.Listbox(frame, bg="#0c1424", fg=TEXT, selectbackground="#1e3b4b", font=(FONT, 10))
        listing.pack(fill="both", expand=True)
        for path in paths:
            listing.insert("end", path.name)
        actions = ttk.Frame(frame)
        actions.pack(fill="x", pady=(10, 0))

        def load_selected() -> None:
            selected = listing.curselection()
            if not selected:
                return
            try:
                content = paths[selected[0]].read_text(encoding="utf-8", errors="replace")
                self._finish_scan(0, paths[selected[0]].stem, "", content, datetime.now(), "", archive=False)
                self.last_target = paths[selected[0]].stem
                self._set_summary(f"Arşiv taraması açıldı · {paths[selected[0]].name}", f"Loaded archived scan · {paths[selected[0]].name}")
                window.destroy()
            except OSError as exc:
                messagebox.showerror("Tarama açılamadı", str(exc), parent=window)

        ttk.Button(actions, text="Seçileni aç", command=load_selected).pack(side="right")
        listing.bind("<Double-Button-1>", lambda _event: load_selected())
        self._apply_language(window)

    def _semantic_scan_lines(self, path: str) -> list[str]:
        root = ET.parse(path).getroot()
        lines: list[str] = []
        for host in root.findall("host"):
            addr = next((node.attrib.get("addr", "") for node in host.findall("address") if node.attrib.get("addrtype") in ("ipv4", "ipv6")), "unknown")
            status = host.find("status")
            lines.append(f"HOST {addr} {status.attrib.get('state', 'unknown') if status is not None else 'unknown'}")
            for port in host.findall("./ports/port"):
                state_node, service_node = port.find("state"), port.find("service")
                state = state_node.attrib.get("state", "unknown") if state_node is not None else "unknown"
                service = service_node.attrib.get("name", "unknown") if service_node is not None else "unknown"
                version = " ".join(service_node.attrib.get(key, "") for key in ("product", "version") if service_node is not None).strip()
                lines.append(f"  {addr} {port.attrib.get('portid')}/{port.attrib.get('protocol')} {state} {service} {version}".rstrip())
        return sorted(lines)

    def compare_scans(self) -> None:
        first = filedialog.askopenfilename(title="A taramasını seç", filetypes=(("Nmap XML", "*.xml"),))
        if not first:
            return
        second = filedialog.askopenfilename(title="B taramasını seç", filetypes=(("Nmap XML", "*.xml"),))
        if not second:
            return
        try:
            a_lines, b_lines = self._semantic_scan_lines(first), self._semantic_scan_lines(second)
        except (OSError, ET.ParseError) as exc:
            messagebox.showerror("Karşılaştırma yapılamadı", str(exc))
            return
        diff = "\n".join(difflib.unified_diff(a_lines, b_lines, fromfile=Path(first).name, tofile=Path(second).name, lineterm="")) or "Tarama sonuçlarında değişiklik bulunmadı."
        window = tk.Toplevel(self)
        window.title("Nexmap · Tarama karşılaştırması")
        window.geometry("900x600")
        window.configure(bg=BG)
        text = tk.Text(window, bg="#0a1120", fg=TEXT, insertbackground=TEXT, font=("DejaVu Sans Mono", 10), wrap="none")
        text.pack(fill="both", expand=True, padx=14, pady=14)
        text.insert("1.0", diff)
        text.tag_configure("added", foreground=ACCENT)
        text.tag_configure("removed", foreground="#ff8383")
        for line_no, line in enumerate(diff.splitlines(), 1):
            if line.startswith("+"):
                text.tag_add("added", f"{line_no}.0", f"{line_no}.end")
            elif line.startswith("-"):
                text.tag_add("removed", f"{line_no}.0", f"{line_no}.end")
        text.configure(state="disabled")
        self._apply_language(window)

    def clear_scan_history(self) -> None:
        if not messagebox.askyesno("Geçmişi temizle", "Nexmap arşivindeki XML taramalarını silmek istiyor musun?"):
            return
        for path in self.scan_archive.glob("*.xml"):
            try:
                path.unlink()
            except OSError:
                pass

    def _finish_scan(self, code: int, target: str, raw_output: str, xml_text: str, started: datetime, error: str, archive: bool = True) -> None:
        self.running = False
        self.progress.stop()
        self.scan_button.configure(state="normal")
        self.cancel_button.configure(state="disabled")
        elapsed = datetime.now() - started
        duration = f"{elapsed.seconds // 60:02d}:{elapsed.seconds % 60:02d}"
        self.stat_host.configure(text=target)
        self.stat_time.configure(text=duration)
        self.last_raw = raw_output
        self.last_xml = xml_text
        self.result_rows = []
        self._set_nse_results([])
        if error:
            self._set_summary(f"Tarama başlatılamadı: {error}", f"Could not start scan: {error}")
            self._append_raw(f"\nHata: {error}\n")
            return
        try:
            root = ET.fromstring(xml_text)
            hosts = root.findall("host")
            nse_findings = extract_nse_outputs(root, target)
            if archive and code == 0:
                self._archive_scan(target, xml_text)
            for row in self.tree.get_children():
                self.tree.delete(row)
            for row in self.host_tree.get_children():
                self.host_tree.delete(row)
            total_open = 0
            for host in hosts:
                addresses = [node.attrib.get("addr", "") for node in host.findall("address") if node.attrib.get("addrtype") in ("ipv4", "ipv6")]
                shown_host = addresses[0] if addresses else target
                hostname = next((node.attrib.get("name", "") for node in host.findall("./hostnames/hostname") if node.attrib.get("name")), "")
                display_host = f"{hostname} ({shown_host})" if hostname and hostname != shown_host else shown_host
                status_node = host.find("status")
                host_state_value = status_node.attrib.get("state", "unknown") if status_node is not None else "unknown"
                mac_node = next((node for node in host.findall("address") if node.attrib.get("addrtype") == "mac"), None)
                uptime_node = host.find("uptime")
                os_node = host.find("os")
                sequence_node = os_node.find("tcpsequence") if os_node is not None else None
                trace_node = host.find("trace")
                trace_hops = [f"{hop.attrib.get('ttl', '?')}: {hop.attrib.get('host', 'unknown')}" for hop in trace_node.findall("hop")] if trace_node is not None else []
                os_match = os_node.find("osmatch") if os_node is not None else None
                os_name = os_match.attrib.get("name", "—") if os_match is not None else "—"
                previous_record = self.inventory.get(shown_host, {})
                host_record: dict[str, object] = {
                    "target": target, "address": shown_host, "name": hostname, "state": host_state_value,
                    "os": os_name,
                    "mac": mac_node.attrib.get("addr", "—") if mac_node is not None else previous_record.get("mac", "—"),
                    "vendor": mac_node.attrib.get("vendor", "—") if mac_node is not None else previous_record.get("vendor", "—"),
                    "uptime": uptime_node.attrib.get("seconds", "—") if uptime_node is not None else previous_record.get("uptime", "—"),
                    "tcp_sequence": sequence_node.attrib.get("difficulty", sequence_node.attrib.get("index", "—")) if sequence_node is not None else previous_record.get("tcp_sequence", "—"),
                    "traceroute": trace_hops or previous_record.get("traceroute", []),
                    "ports": dict(previous_record.get("ports", {})),
                }
                ports = host.find("ports")
                open_ports = []
                if ports is not None:
                    for port_node in ports.findall("port"):
                        state_node = port_node.find("state")
                        service_node = port_node.find("service")
                        state = state_node.attrib.get("state", "unknown") if state_node is not None else "unknown"
                        service = service_node.attrib.get("name", "unknown") if service_node is not None else "unknown"
                        product = service_node.attrib.get("product", "") if service_node is not None else ""
                        version = service_node.attrib.get("version", "") if service_node is not None else ""
                        extra = service_node.attrib.get("extrainfo", "") if service_node is not None else ""
                        script_nodes = port_node.findall("script")
                        script_text = " | ".join(f"{item.attrib.get('id', 'NSE')}: {item.attrib.get('output', '')}" for item in script_nodes)
                        if script_text:
                            extra = f"{extra}; {script_text}" if extra else script_text
                        port_number = int(port_node.attrib.get("portid", "0"))
                        protocol = port_node.attrib.get("protocol", "tcp")
                        purpose = self._scan_port_purpose(port_number, service)
                        row_values = (display_host, f"{port_number}/{protocol}", state, service, " ".join(x for x in (product, version) if x) or "—", extra or "—", purpose)
                        row_tags = ("open" if state == "open" else "closed",)
                        self.result_rows.append((row_values, row_tags))
                        host_record["ports"][f"{port_number}/{protocol}"] = {"port": port_number, "protocol": protocol, "state": state, "service": service, "version": version, "purpose": purpose, "script": script_text}
                        if state == "open":
                            open_ports.append(f"{port_number}/{protocol}")
                self.inventory[shown_host] = host_record
                total_open += len(open_ports)
                self.host_tree.insert("", "end", values=(shown_host, host_state_value, ", ".join(open_ports) or "—", host_record["mac"], host_record["vendor"], host_record["uptime"], os_name))
            self._set_nse_results(nse_findings)
            self._filter_result_rows()
            self.stat_host.configure(text=f"{len(hosts)} host" if len(hosts) == 1 else f"{len(hosts)} hosts")
            self.stat_open.configure(text=str(total_open))
            if not total_open:
                self._set_text(self.empty_label, "Açık port bulunamadı.\nHam Nmap çıktısını üstteki sekmede incele.", "No open ports found.\nReview the Raw Nmap Output tab.")
                self.empty_label.place(relx=.5, rely=.58, anchor="center")
            else:
                self.empty_label.place_forget()
            if not raw_output:
                raw_output = f"XML tarama dosyası yüklendi: {target}\nNmap normal çıktı metni XML dosyasında bulunmuyor.\n"
                self.last_raw = raw_output
                self._set_raw(raw_output)
            if code == 0:
                self._set_summary(f"Tarama tamamlandı · {len(hosts)} host · {total_open} açık port · {len(nse_findings)} NSE çıktısı", f"Scan complete · {len(hosts)} hosts · {total_open} open ports · {len(nse_findings)} NSE outputs")
            else:
                self._set_summary(f"Nmap çıkış kodu: {code} · Sonuçlar kısmi olabilir", f"Nmap exit code: {code} · Results may be partial")
        except ET.ParseError:
            self.stat_open.configure(text="—")
            self._set_summary(f"Nmap çıkış kodu: {code} · Ham çıktıyı inceleyin", f"Nmap exit code: {code} · Review the raw output")
            self._append_raw("\nXML sonuçları okunamadı. Ham çıktı yukarıda gösteriliyor.\n")

    def _set_raw(self, text: str) -> None:
        self.raw_text.configure(state="normal")
        self.raw_text.delete("1.0", "end")
        self.raw_text.insert("end", text)
        self.raw_text.configure(state="disabled")

    def _append_raw(self, text: str) -> None:
        self.raw_text.configure(state="normal")
        self.raw_text.insert("end", text)
        self.raw_text.see("end")
        self.raw_text.configure(state="disabled")

    def save_output(self) -> None:
        if self.is_demo:
            messagebox.showinfo(self._ui_text("Örnek görünüm"), self._ui_text("Bu satırlar yalnızca arayüz demosudur. Kaydetmek için gerçek bir tarama başlat."))
            return
        if not self.last_raw and not self.last_xml:
            messagebox.showinfo(self._ui_text("Çıktı yok"), self._ui_text("Kaydetmek için önce bir tarama yapın."))
            return
        path = filedialog.asksaveasfilename(title=self._ui_text("Nexmap çıktısını kaydet"), initialfile=f"nexmap-{self.last_target or 'scan'}.txt", defaultextension=".txt", filetypes=((self._ui_text("Metin"), "*.txt"), ("XML", "*.xml"), (self._ui_text("Tüm dosyalar"), "*.*")))
        if path:
            content = self.last_xml if path.lower().endswith(".xml") else self.last_raw
            Path(path).write_text(content, encoding="utf-8")
            self._set_summary(f"Çıktı kaydedildi · {path}", f"Output saved · {path}")


if __name__ == "__main__":
    Nexmap().mainloop()
