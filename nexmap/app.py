#!/usr/bin/env python3
"""Nexmap: a small Linux desktop interface for Nmap."""

from __future__ import annotations

import ipaddress
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import tkinter as tk
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk


BG = "#0b1020"
PANEL = "#111a2e"
PANEL_2 = "#17233b"
TEXT = "#e6edf7"
MUTED = "#93a4bd"
ACCENT = "#61e6c1"
BLUE = "#70a7ff"
FONT = "DejaVu Sans"


def valid_target(value: str) -> bool:
    value = value.strip()
    if not value or len(value) > 253 or value.startswith("-"):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    if "/" in value or " " in value or ".." in value:
        return False
    try:
        ascii_name = value.rstrip(".").encode("idna").decode("ascii")
    except UnicodeError:
        return False
    return all(
        len(label) <= 63
        and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
        for label in ascii_name.split(".")
    )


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


class Nexmap(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Nexmap")
        self.geometry("1180x790")
        self.minsize(900, 650)
        self.configure(bg=BG)
        self.events: queue.Queue = queue.Queue()
        self.running = False
        self.is_demo = False
        self.last_raw = ""
        self.last_xml = ""
        self.last_target = ""
        self._setup_style()
        self._build()
        self.after(100, self._process_events)
        self._check_nmap()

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
        outer = ttk.Frame(self, padding=(28, 22, 28, 20))
        outer.pack(fill="both", expand=True)

        top = ttk.Frame(outer)
        top.pack(fill="x", pady=(0, 18))
        brand = ttk.Frame(top)
        brand.pack(side="left", fill="x", expand=True)
        ttk.Label(brand, text="NEXMAP   /   AĞ KEŞİF MASASI", style="Accent.TLabel").pack(anchor="w", pady=(0, 3))
        ttk.Label(brand, text="Ağını daha net gör.", style="Title.TLabel").pack(anchor="w")
        ttk.Button(top, text="?  Nasıl kullanılır?", command=self.show_guide).pack(side="right", padx=(12, 0), pady=13)
        self.nmap_badge = ttk.Label(top, text="●  Nmap kontrol ediliyor", style="Accent.TLabel")
        self.nmap_badge.pack(side="right", anchor="ne", pady=15)

        form = ttk.Frame(outer, style="Panel.TFrame", padding=18)
        form.pack(fill="x", pady=(0, 16))
        ttk.Label(form, text="Yeni tarama", style="Section.TLabel").grid(row=0, column=0, columnspan=5, sticky="w", pady=(0, 14))
        ttk.Label(form, text="HEDEF", style="PanelMuted.TLabel").grid(row=1, column=0, sticky="w", padx=(0, 12))
        ttk.Label(form, text="PORTLAR", style="PanelMuted.TLabel").grid(row=1, column=1, sticky="w", padx=(12, 12))
        ttk.Label(form, text="PROFİL", style="PanelMuted.TLabel").grid(row=1, column=2, sticky="w", padx=(12, 12))
        self.target_var = tk.StringVar()
        self.target_entry = ttk.Entry(form, textvariable=self.target_var)
        self.target_entry.grid(row=2, column=0, sticky="ew", padx=(0, 12))
        self.target_entry.insert(0, "192.168.1.1")
        self.target_entry.bind("<Return>", lambda _e: self.start_scan())
        self.ports_var = tk.StringVar()
        self.ports_entry = ttk.Entry(form, textvariable=self.ports_var, width=19)
        self.ports_entry.grid(row=2, column=1, sticky="ew", padx=12)
        self.ports_entry.insert(0, "")
        self.profile_var = tk.StringVar(value="Servis tanıma")
        self.profile = ttk.Combobox(form, textvariable=self.profile_var, values=("Hızlı kontrol", "Servis tanıma"), state="readonly", width=20)
        self.profile.grid(row=2, column=2, sticky="ew", padx=12)
        self.scan_button = ttk.Button(form, text="▶  Taramayı başlat", style="Go.TButton", command=self.start_scan)
        self.scan_button.grid(row=2, column=3, sticky="e", padx=(12, 0))
        ttk.Label(form, text="Tek bir IP ya da alan adı · Portları boş bırakırsan en yaygın 1.000 TCP portu taranır", style="PanelMuted.TLabel").grid(row=3, column=0, columnspan=3, sticky="w", pady=(12, 0))
        ttk.Button(form, text="Örnek bilgileri doldur", command=self.fill_example).grid(row=3, column=3, sticky="e", padx=(12, 0), pady=(8, 0))
        for col, weight in ((0, 3), (1, 1), (2, 1)):
            form.columnconfigure(col, weight=weight)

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
        ttk.Button(result_head, text="◈  Örnek sonuçları gör", command=self.preview_example).pack(side="right")
        tabs = ttk.Notebook(result_panel)
        tabs.pack(fill="both", expand=True)
        readable = tk.Frame(tabs, bg=PANEL)
        raw = tk.Frame(tabs, bg=PANEL)
        tabs.add(readable, text="  ◈  Okunabilir sonuç  ")
        tabs.add(raw, text="  { }  Ham Nmap çıktısı  ")

        stats = tk.Frame(readable, bg=PANEL)
        stats.pack(fill="x", pady=(2, 13))
        self.stat_host = self._stat(stats, "HEDEF", "—")
        self.stat_open = self._stat(stats, "AÇIK PORT", "—")
        self.stat_time = self._stat(stats, "SÜRE", "—")
        for i in range(3):
            stats.columnconfigure(i, weight=1)

        table_frame = tk.Frame(readable, bg=PANEL)
        table_frame.pack(fill="both", expand=True)
        columns = ("port", "state", "service", "version", "detail")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        headings = (("port", "PORT / PROTOKOL", 145), ("state", "DURUM", 105), ("service", "SERVİS", 145), ("version", "SÜRÜM", 190), ("detail", "AÇIKLAMA", 270))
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

    def _stat(self, parent: tk.Widget, label: str, value: str) -> tk.Label:
        frame = tk.Frame(parent, bg=PANEL_2, padx=13, pady=10)
        frame.pack(side="left", fill="x", expand=True, padx=(0, 8))
        tk.Label(frame, text=label, bg=PANEL_2, fg=MUTED, font=(FONT, 8, "bold")).pack(anchor="w")
        value_label = tk.Label(frame, text=value, bg=PANEL_2, fg=TEXT, font=(FONT, 13, "bold"))
        value_label.pack(anchor="w", pady=(3, 0))
        return value_label

    def fill_example(self) -> None:
        self.target_var.set("192.168.1.1")
        self.ports_var.set("22,80,443")
        self.profile_var.set("Servis tanıma")
        self.target_entry.focus_set()
        self.summary.configure(text="Örnek hazır · Bu adres çoğu ev ağında modem/router olabilir; kendi ağında doğru hedefi kullan.")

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
            ("01", "Hedefi yaz", "Kendi cihazının IP adresini veya izinli olduğun bir sunucu alan adını gir."),
            ("02", "Portları seç", "Örnek: 22,80,443. Boş bırakırsan en yaygın 1.000 TCP portu taranır."),
            ("03", "Profili seç ve tara", "Hızlı kontrol temel port durumlarını bulur. Servis tanıma, servis adı ve sürümünü de araştırır."),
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
        tk.Label(body, text="Örnek: 192.168.1.1  ·  Portlar: 22,80,443  ·  Servis tanıma", bg=BG, fg=BLUE, font=(FONT, 9, "bold")).pack(anchor="w", pady=(10, 14))
        buttons = tk.Frame(body, bg=BG)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Örneği forma doldur", command=lambda: (self.fill_example(), guide.destroy())).pack(side="left")
        ttk.Button(buttons, text="Kapat", command=guide.destroy).pack(side="right")

    def preview_example(self) -> None:
        if self.running:
            return
        self.is_demo = True
        self.last_target = "192.168.1.20"
        self.stat_host.configure(text="192.168.1.20 · DEMO")
        self.stat_open.configure(text="3")
        self.stat_time.configure(text="00:04")
        examples = (
            ("22/tcp", "open", "ssh", "OpenSSH 9.6", "Ubuntu Linux"),
            ("80/tcp", "open", "http", "nginx 1.24", "Web servisi"),
            ("443/tcp", "open", "https", "nginx 1.24", "TLS etkin"),
        )
        for row in self.tree.get_children():
            self.tree.delete(row)
        for row in examples:
            self.tree.insert("", "end", values=row, tags=("open",))
        self.empty_label.place_forget()
        self.summary.configure(text="ÖRNEK GÖRÜNÜM · Bu satırlar deneme verisidir, gerçek tarama yapılmadı.")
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

    def _check_nmap(self) -> None:
        path = shutil.which("nmap")
        if not path:
            self.nmap_badge.configure(text="●  Nmap bulunamadı", foreground="#ffb36d")
            self.version_label.configure(text="Nmap gerekli · README'ye bakın")
            return
        try:
            version = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=4).stdout.splitlines()[0]
        except Exception:
            version = "Nmap bulundu"
        self.nmap_badge.configure(text="●  Nmap hazır", foreground=ACCENT)
        self.version_label.configure(text=version)

    def start_scan(self) -> None:
        if self.running:
            return
        target = self.target_var.get().strip()
        ports = self.ports_var.get().strip()
        if not valid_target(target):
            messagebox.showerror("Geçersiz hedef", "Tek bir geçerli IPv4/IPv6 adresi veya alan adı girin.")
            self.target_entry.focus_set()
            return
        if not valid_ports(ports):
            messagebox.showerror("Geçersiz portlar", "Örnek: 22,80,443 veya 1-1024,8080. Portlar 1–65535 arasında olmalı.")
            self.ports_entry.focus_set()
            return
        executable = shutil.which("nmap")
        if not executable:
            messagebox.showerror("Nmap bulunamadı", "Önce dağıtımınızın paket yöneticisiyle Nmap'i yükleyin. Kurulum adımları README'de.")
            return
        self.running = True
        self.is_demo = False
        self.last_target = target
        self.scan_button.configure(state="disabled")
        self.progress.start(10)
        self.summary.configure(text=f"{target} taranıyor…")
        self.empty_label.place_forget()
        self._set_raw(f"Nexmap · {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\nHedef: {target}\nTarama devam ediyor…\n")
        for row in self.tree.get_children():
            self.tree.delete(row)
        started = datetime.now()
        threading.Thread(target=self._scan_worker, args=(executable, target, ports, self.profile_var.get(), started), daemon=True).start()

    def _scan_worker(self, executable: str, target: str, ports: str, profile: str, started: datetime) -> None:
        with tempfile.NamedTemporaryFile(prefix="nexmap-", suffix=".xml", delete=False) as tmp:
            xml_path = tmp.name
        args = [executable, "-n", "-T4", "-oX", xml_path, "-oN", "-", "-sT"]
        if profile == "Servis tanıma":
            args.append("-sV")
        args += ["-p", ports] if ports else ["--top-ports", "1000"]
        args.append(target)
        try:
            proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)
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

    def _finish_scan(self, code: int, target: str, raw_output: str, xml_text: str, started: datetime, error: str) -> None:
        self.running = False
        self.progress.stop()
        self.scan_button.configure(state="normal")
        elapsed = datetime.now() - started
        duration = f"{elapsed.seconds // 60:02d}:{elapsed.seconds % 60:02d}"
        self.stat_host.configure(text=target)
        self.stat_time.configure(text=duration)
        self.last_raw = raw_output
        self.last_xml = xml_text
        if error:
            self.summary.configure(text=f"Tarama başlatılamadı: {error}")
            self._append_raw(f"\nHata: {error}\n")
            return
        try:
            root = ET.fromstring(xml_text)
            host = root.find("host")
            addresses = []
            if host is not None:
                addresses = [node.attrib.get("addr", "") for node in host.findall("address") if node.attrib.get("addrtype") in ("ipv4", "ipv6")]
            shown_host = addresses[0] if addresses else target
            ports = host.find("ports") if host is not None else None
            rows = []
            if ports is not None:
                for port_node in ports.findall("port"):
                    state_node = port_node.find("state")
                    service_node = port_node.find("service")
                    state = state_node.attrib.get("state", "unknown") if state_node is not None else "unknown"
                    service = service_node.attrib.get("name", "unknown") if service_node is not None else "unknown"
                    product = service_node.attrib.get("product", "") if service_node is not None else ""
                    version = service_node.attrib.get("version", "") if service_node is not None else ""
                    extra = service_node.attrib.get("extrainfo", "") if service_node is not None else ""
                    self.tree.insert("", "end", values=(f"{port_node.attrib.get('portid', '?')}/{port_node.attrib.get('protocol', 'tcp')}", state, service, " ".join(x for x in (product, version) if x) or "—", extra or "—"), tags=("open" if state == "open" else "closed",))
                    if state == "open":
                        rows.append(port_node)
            self.stat_host.configure(text=shown_host)
            self.stat_open.configure(text=str(len(rows)))
            if not rows:
                self.empty_label.configure(text="Açık port bulunamadı.\nHam Nmap çıktısını üstteki sekmede incele.")
                self.empty_label.place(relx=.5, rely=.58, anchor="center")
            else:
                self.empty_label.place_forget()
            host_state = "yanıt verdi" if (host is not None and host.find("status") is not None and host.find("status").attrib.get("state") == "up") else "tarandı"
            self.summary.configure(text=f"Tarama tamamlandı · {shown_host} {host_state} · {len(rows)} açık port bulundu" if code == 0 else f"Nmap çıkış kodu: {code} · Sonuçlar kısmi olabilir")
        except ET.ParseError:
            self.stat_open.configure(text="—")
            self.summary.configure(text=f"Nmap çıkış kodu: {code} · Ham çıktıyı inceleyin")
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
            messagebox.showinfo("Örnek görünüm", "Bu satırlar yalnızca arayüz demosudur. Kaydetmek için gerçek bir tarama başlat.")
            return
        if not self.last_raw and not self.last_xml:
            messagebox.showinfo("Çıktı yok", "Kaydetmek için önce bir tarama yapın.")
            return
        path = filedialog.asksaveasfilename(title="Nexmap çıktısını kaydet", initialfile=f"nexmap-{self.last_target or 'scan'}.txt", defaultextension=".txt", filetypes=(("Metin", "*.txt"), ("XML", "*.xml"), ("Tüm dosyalar", "*.*")))
        if path:
            content = self.last_xml if path.lower().endswith(".xml") else self.last_raw
            Path(path).write_text(content, encoding="utf-8")
            self.summary.configure(text=f"Çıktı kaydedildi · {path}")


if __name__ == "__main__":
    Nexmap().mainloop()
