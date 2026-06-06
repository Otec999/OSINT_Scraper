#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
🕵️ OSINT Scraper v1.0 — Инструмент разведки по открытым источникам
===============================================================
Сбор данных: WHOIS, Email (HaveIBeenPwned), Social Media, Phone, DNS
GUI: PyQt6 (тёмная тема, асинхронные потоки)
"""

import sys
import os
import re
import json
import html
import socket
import time
import urllib.parse
from datetime import datetime
from typing import Optional, Dict, List, Tuple
import hashlib

# Qt
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLineEdit, QTextEdit, QLabel, QProgressBar,
    QFileDialog, QMessageBox, QGroupBox, QGridLayout, QCheckBox,
    QComboBox, QFrame
)
from PyQt6.QtCore import Qt, QThread, pyqtSignal, QTimer
from PyQt6.QtGui import QFont, QAction

# OSINT libs
import requests
from bs4 import BeautifulSoup
from fake_useragent import UserAgent
import phonenumbers
from phonenumbers import carrier, geocoder, timezone as pn_timezone
import whois
import dns.resolver
import dns.exception

# ============================================================
#  СТИЛИ
# ============================================================

DARK_STYLE = """
QMainWindow, QWidget {
    background-color: #1a1b2e;
    color: #e0e0e0;
    font-family: 'Segoe UI', 'Consolas', monospace;
    font-size: 13px;
}
QLabel#titleLabel {
    font-size: 24px; font-weight: bold; color: #7c5cfc; padding: 5px;
}
QLabel#subLabel {
    font-size: 11px; color: #888;
}
QPushButton#moduleBtn {
    background-color: #252742; color: #aaa; border: 1px solid #3a3d5c;
    border-radius: 8px; padding: 10px 18px; font-size: 13px; font-weight: bold;
    min-width: 100px;
}
QPushButton#moduleBtn:hover {
    background-color: #2e3155; color: #fff; border-color: #7c5cfc;
}
QPushButton#moduleBtn:checked {
    background-color: #7c5cfc; color: #fff; border-color: #7c5cfc;
}
QPushButton#primaryBtn {
    background-color: #7c5cfc; color: #fff; border: none;
    border-radius: 6px; padding: 10px 25px; font-size: 14px; font-weight: bold;
}
QPushButton#primaryBtn:hover { background-color: #6a4de6; }
QPushButton#primaryBtn:pressed { background-color: #5b3fd0; }
QPushButton#secondBtn {
    background-color: #252742; color: #aaa; border: 1px solid #3a3d5c;
    border-radius: 6px; padding: 10px 20px; font-size: 13px;
}
QPushButton#secondBtn:hover { background-color: #2e3155; color: #fff; }
QLineEdit {
    background-color: #252742; color: #e0e0e0; border: 1px solid #3a3d5c;
    border-radius: 6px; padding: 10px 14px; font-size: 14px;
}
QLineEdit:focus { border-color: #7c5cfc; }
QTextEdit {
    background-color: #1e1f35; color: #e0e0e0; border: 1px solid #3a3d5c;
    border-radius: 6px; padding: 10px;
    font-family: 'Consolas', 'Courier New', monospace; font-size: 12px;
}
QProgressBar {
    background-color: #252742; border: 1px solid #3a3d5c;
    border-radius: 6px; text-align: center; color: #fff;
    font-size: 11px; height: 22px;
}
QProgressBar::chunk {
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0,
        stop:0 #7c5cfc, stop:1 #a78bfa);
    border-radius: 5px;
}
QGroupBox {
    background-color: #1e1f35; border: 1px solid #3a3d5c;
    border-radius: 8px; margin-top: 12px; padding: 15px 10px 10px 10px;
    font-weight: bold; color: #7c5cfc;
}
QGroupBox::title {
    subcontrol-origin: margin; subcontrol-position: top left;
    padding: 4px 10px; color: #7c5cfc;
}
QComboBox {
    background-color: #252742; color: #e0e0e0; border: 1px solid #3a3d5c;
    border-radius: 6px; padding: 8px 12px; min-width: 120px;
}
QComboBox:hover { border-color: #7c5cfc; }
QComboBox::drop-down { border: none; width: 30px; }
QComboBox QAbstractItemView {
    background-color: #252742; color: #e0e0e0;
    border: 1px solid #3a3d5c; selection-background-color: #7c5cfc;
}
QCheckBox { color: #e0e0e0; spacing: 8px; }
QCheckBox::indicator {
    width: 18px; height: 18px; border-radius: 4px;
    border: 1px solid #3a3d5c; background-color: #252742;
}
QCheckBox::indicator:checked {
    background-color: #7c5cfc; border-color: #7c5cfc;
}
QScrollBar:vertical {
    background-color: #1e1f35; width: 10px; border: none;
}
QScrollBar::handle:vertical {
    background-color: #3a3d5c; border-radius: 5px; min-height: 30px;
}
QScrollBar::handle:vertical:hover { background-color: #7c5cfc; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
QScrollBar:horizontal {
    background-color: #1e1f35; height: 10px; border: none;
}
QScrollBar::handle:horizontal {
    background-color: #3a3d5c; border-radius: 5px; min-width: 30px;
}
QScrollBar::handle:horizontal:hover { background-color: #7c5cfc; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }
"""

# ============================================================
#  УТИЛИТЫ
# ============================================================

def get_headers() -> dict:
    ua = UserAgent()
    return {
        "User-Agent": ua.random,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "DNT": "1",
        "Connection": "keep-alive",
        "Upgrade-Insecure-Requests": "1",
    }

# ============================================================
#  МОДУЛИ OSINT
# ============================================================

class WhoisModule:
    """WHOIS информация о домене."""

    @staticmethod
    def analyze(domain: str) -> Tuple[str, dict]:
        result = []
        data = {"module": "WHOIS", "domain": domain, "status": "ok", "records": {}}

        domain = domain.strip().lower()
        domain = re.sub(r'^https?://', '', domain)
        domain = domain.split('/')[0]
        domain = domain.split('@')[-1].split(':')[0]

        result.append(f"🌐 WHOIS: {domain}")
        result.append("─" * 50)

        try:
            w = whois.whois(domain)
            fields = [
                ("Домен", "domain_name"),
                ("Создан", "creation_date"),
                ("Истекает", "expiration_date"),
                ("Обновлён", "updated_date"),
                ("Регистратор", "registrar"),
                ("WHOIS сервер", "whois_server"),
                ("Статус", "status"),
                ("Организация", "org"),
                ("Страна", "country"),
                ("Email", "emails"),
                ("DNS", "name_servers"),
            ]
            for label, key in fields:
                val = w.get(key)
                if val:
                    if isinstance(val, list):
                        val = ", ".join(str(v) for v in val)
                    result.append(f"  {label:15s}: {val}")
                    data["records"][label] = str(val)
        except Exception as e:
            result.append(f"  ❌ Ошибка: {e}")
            data["status"] = "error"
            data["error"] = str(e)

        return "\n".join(result), data


class EmailModule:
    """Email анализ: утечки, Gravatar."""

    @staticmethod
    def analyze(email: str) -> Tuple[str, dict]:
        result = []
        data = {"module": "Email", "email": email, "status": "ok", "records": {}}

        email = email.strip().lower()
        if not re.match(r'^[^@]+@[^@]+\.[^@]+$', email):
            return "❌ Некорректный email\n", {"module": "Email", "status": "error", "error": "Invalid email"}

        result.append(f"📧 Email: {email}")
        result.append("─" * 50)
        result.append(f"  Username: {email.split('@')[0]}")
        result.append(f"  Домен:    {email.split('@')[1]}")

        data["records"]["username"] = email.split('@')[0]
        data["records"]["domain"] = email.split('@')[1]

        # Gravatar
        result.append(f"\n📸 Gravatar:")
        email_hash = hashlib.md5(email.encode()).hexdigest()
        data["records"]["gravatar_hash"] = email_hash
        try:
            resp = requests.get(
                f"https://www.gravatar.com/avatar/{email_hash}?d=404",
                headers=get_headers(), timeout=5
            )
            if resp.status_code == 200:
                result.append(f"  ✅ Профиль существует")
                data["records"]["gravatar"] = True
            else:
                result.append(f"  ❌ Gravatar не найден")
                data["records"]["gravatar"] = False
        except Exception as e:
            result.append(f"  ⚠️ Ошибка: {e}")

        # HIBP check
        result.append(f"\n🔍 HaveIBeenPwned:")
        try:
            resp = requests.get(
                f"https://haveibeenpwned.com/account/{email}",
                headers=get_headers(), timeout=8
            )
            if resp.status_code == 200:
                soup = BeautifulSoup(resp.text, 'lxml')
                breaches = soup.find_all('li', class_='breach')
                if breaches:
                    result.append(f"  ⚠️ Найдено утечек: {len(breaches)}")
                    for b in breaches[:5]:
                        result.append(f"     • {b.get_text(strip=True)}")
                else:
                    result.append(f"  ✅ Утечек не найдено")
            else:
                result.append(f"  ℹ️ Страница недоступна (код {resp.status_code})")
        except Exception as e:
            result.append(f"  ⚠️ HIBP: {e}")

        return "\n".join(result), data


class SocialModule:
    """Поиск профилей по username."""

    PLATFORMS = [
        ("Twitter/X", "https://twitter.com/{}"),
        ("Instagram", "https://www.instagram.com/{}"),
        ("GitHub", "https://github.com/{}"),
        ("Reddit", "https://www.reddit.com/user/{}"),
        ("Telegram", "https://t.me/{}"),
        ("YouTube", "https://www.youtube.com/@{}"),
        ("TikTok", "https://www.tiktok.com/@{}"),
        ("Facebook", "https://www.facebook.com/{}"),
        ("LinkedIn", "https://www.linkedin.com/in/{}"),
        ("Pinterest", "https://www.pinterest.com/{}/"),
        ("Tumblr", "https://{}.tumblr.com"),
        ("Snapchat", "https://www.snapchat.com/add/{}"),
        ("Steam", "https://steamcommunity.com/id/{}"),
        ("Twitch", "https://www.twitch.tv/{}"),
        ("Medium", "https://medium.com/@{}"),
        ("Dev.to", "https://dev.to/{}"),
        ("Keybase", "https://keybase.io/{}"),
        ("GitLab", "https://gitlab.com/{}"),
        ("Bitbucket", "https://bitbucket.org/{}/"),
        ("VK", "https://vk.com/{}"),
        ("Habr", "https://habr.com/users/{}/"),
        ("Pikabu", "https://pikabu.ru/@{}"),
    ]

    @staticmethod
    def analyze(username: str) -> Tuple[str, dict]:
        result = []
        data = {"module": "Social", "username": username, "status": "ok", "profiles": {}}

        username = username.strip().lower().replace(' ', '_')
        if not username:
            return "❌ Пустой username\n", {"module": "Social", "status": "error", "error": "Empty"}

        result.append(f"🔗 Username: {username}")
        result.append("─" * 50)
        found = 0

        session = requests.Session()
        session.headers.update(get_headers())

        for platform, url_template in SocialModule.PLATFORMS:
            url = url_template.format(username)
            try:
                resp = session.get(url, timeout=6, allow_redirects=True)
                if resp.status_code == 200:
                    result.append(f"  ✅ [{platform:15s}] {url}")
                    data["profiles"][platform] = url
                    found += 1
                elif resp.status_code == 429:
                    result.append(f"  ⚠️ [{platform:15s}] Rate limit")
                    time.sleep(1)
            except:
                continue

        result.append(f"\n✅ Найдено профилей: {found}")
        data["summary"] = {"found": found}

        return "\n".join(result), data


class PhoneModule:
    """Анализ номера телефона."""

    @staticmethod
    def analyze(phone_str: str) -> Tuple[str, dict]:
        result = []
        data = {"module": "Phone", "phone": phone_str, "status": "ok", "records": {}}

        phone_str = phone_str.strip()
        result.append(f"📞 Номер: {phone_str}")
        result.append("─" * 50)

        parsed = None
        for region in [None, 'US', 'GB', 'RU', 'DE', 'FR', 'IT', 'ES', 'UA', 'KZ', 'BY']:
            try:
                parsed = phonenumbers.parse(phone_str, region)
                if phonenumbers.is_possible_number(parsed):
                    break
            except:
                continue

        if not parsed:
            result.append(f"  ❌ Некорректный номер")
            data["status"] = "error"
            return "\n".join(result), data

        valid = phonenumbers.is_valid_number(parsed)
        result.append(f"  ✅ Валидный: {'ДА' if valid else 'НЕТ'}")

        national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
        internat = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)

        result.append(f"  📞 Национальный:  {national}")
        result.append(f"  🌍 Международный: {internat}")
        result.append(f"  🔢 E164:          {e164}")

        data["records"]["national"] = national
        data["records"]["international"] = internat
        data["records"]["e164"] = e164

        # Страна
        country = phonenumbers.region_code_for_number(parsed)
        country_name = geocoder.description_for_number(parsed, "ru")
        result.append(f"  🌍 Страна: {country_name or '?'} ({country or '?'})")
        data["records"]["country"] = country_name or country

        # Оператор
        try:
            op = carrier.name_for_number(parsed, "ru")
            if op:
                result.append(f"  📡 Оператор: {op}")
                data["records"]["carrier"] = op
        except:
            pass

        # Тип номера
        ntype = phonenumbers.number_type(parsed)
        types = {
            phonenumbers.PhoneNumberType.MOBILE: "Мобильный",
            phonenumbers.PhoneNumberType.FIXED_LINE: "Городской",
            phonenumbers.PhoneNumberType.VOIP: "VoIP",
            phonenumbers.PhoneNumberType.TOLL_FREE: "Бесплатный",
            phonenumbers.PhoneNumberType.PREMIUM_RATE: "Платный",
        }
        result.append(f"  📋 Тип: {types.get(ntype, 'Неизвестный')}")
        data["records"]["type"] = types.get(ntype, "Unknown")

        return "\n".join(result), data


class DnsModule:
    """DNS запросы."""

    RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']

    @staticmethod
    def analyze(domain: str) -> Tuple[str, dict]:
        result = []
        data = {"module": "DNS", "domain": domain, "status": "ok", "records": {}}

        domain = domain.strip().lower()
        domain = re.sub(r'^https?://', '', domain)
        domain = domain.split('/')[0]

        result.append(f"🌍 DNS: {domain}")
        result.append("─" * 50)

        # IP
        try:
            ip = socket.gethostbyname(domain)
            result.append(f"  🌐 IP: {ip}")
            data["records"]["ip"] = ip
        except:
            result.append(f"  ❌ Домен не разрешается")

        # DNS записи
        for rtype in DnsModule.RECORD_TYPES:
            try:
                answers = dns.resolver.resolve(domain, rtype, lifetime=5)
                for r in answers:
                    result.append(f"  {rtype:6s}: {r}")
                    if rtype not in data["records"]:
                        data["records"][rtype] = []
                    data["records"][rtype].append(str(r))
            except dns.resolver.NoAnswer:
                pass
            except dns.resolver.NXDOMAIN:
                result.append(f"  ❌ NXDOMAIN")
                break
            except:
                pass

        return "\n".join(result), data


# ============================================================
#  ПОТОК АНАЛИЗА
# ============================================================

class AnalysisWorker(QThread):
    progress = pyqtSignal(int, str)
    result_ready = pyqtSignal(str, dict)
    finished = pyqtSignal()

    def __init__(self, module: str, query: str):
        super().__init__()
        self.module = module
        self.query = query

    def run(self):
        modules = {
            "WHOIS": WhoisModule.analyze,
            "Email": EmailModule.analyze,
            "Social": SocialModule.analyze,
            "Phone": PhoneModule.analyze,
            "DNS": DnsModule.analyze,
        }
        func = modules.get(self.module)
        if not func:
            self.result_ready.emit("❌ Неизвестный модуль", {})
            self.finished.emit()
            return

        self.progress.emit(20, f"Запуск {self.module}...")
        try:
            self.progress.emit(40, "Выполнение запросов...")
            text, data = func(self.query)
            self.progress.emit(80, "Форматирование...")

            header = f"🕵️ OSINT Scraper — {self.module}\n"
            header += f"📅 {datetime.now():%Y-%m-%d %H:%M:%S}\n"
            header += f"📝 Запрос: {self.query}\n\n"
            full = header + text

            self.progress.emit(100, "✅ Готово!")
            self.result_ready.emit(full, data)
        except Exception as e:
            self.result_ready.emit(f"❌ Ошибка: {e}", {"error": str(e)})
        finally:
            self.finished.emit()


# ============================================================
#  ГЛАВНОЕ ОКНО
# ============================================================

class OSINTScraper(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("🕵️ OSINT Scraper v1.0")
        self.setMinimumSize(1100, 750)
        self.setStyleSheet(DARK_STYLE)

        self.current_module = "WHOIS"
        self.current_data = {}
        self.worker = None

        self._setup_ui()
        QTimer.singleShot(300, self._startup_animation)

    def _startup_animation(self):
        for i in range(1, 101, 20):
            QTimer.singleShot(i * 10, lambda v=i: self.progress.setValue(v))
        QTimer.singleShot(1200, lambda: self.progress.setValue(0))

    def _setup_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(20, 10, 20, 10)
        layout.setSpacing(10)

        # Header
        header = QHBoxLayout()
        title = QLabel("🕵️ OSINT Scraper")
        title.setObjectName("titleLabel")
        sub = QLabel("Инструмент разведки по открытым источникам • v1.0")
        sub.setObjectName("subLabel")
        header.addWidget(title)
        header.addWidget(sub)
        header.addStretch()
        layout.addLayout(header)

        # Module buttons
        mod_layout = QHBoxLayout()
        mod_layout.setSpacing(8)
        self.module_btns = {}

        for label, mod in [("🌐 WHOIS", "WHOIS"), ("📧 Email", "Email"),
                            ("🔗 Social", "Social"), ("📞 Phone", "Phone"),
                            ("🌍 DNS", "DNS")]:
            btn = QPushButton(label)
            btn.setObjectName("moduleBtn")
            btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda checked, m=mod: self._switch_module(m))
            self.module_btns[mod] = btn
            mod_layout.addWidget(btn)

        self.module_btns["WHOIS"].setChecked(True)
        layout.addLayout(mod_layout)

        # Input area
        input_group = QGroupBox("Введите данные для анализа")
        input_grid = QGridLayout()

        self.input_field = QLineEdit()
        self.input_field.setPlaceholderText("example.com, user@email.com, username, +1234567890...")
        self.input_field.returnPressed.connect(self._start_analysis)

        self.analyze_btn = QPushButton("🔍 Начать анализ")
        self.analyze_btn.setObjectName("primaryBtn")
        self.analyze_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.analyze_btn.clicked.connect(self._start_analysis)

        input_grid.addWidget(QLabel("Данные:"), 0, 0)
        input_grid.addWidget(self.input_field, 0, 1)
        input_grid.addWidget(self.analyze_btn, 0, 2)
        input_group.setLayout(input_grid)
        layout.addWidget(input_group)

        # Progress
        progress_layout = QHBoxLayout()
        self.progress = QProgressBar()
        self.progress.setTextVisible(True)
        self.progress_label = QLabel("")
        self.progress_label.setStyleSheet("color: #888; font-size: 11px;")
        progress_layout.addWidget(self.progress, 1)
        progress_layout.addWidget(self.progress_label)
        layout.addLayout(progress_layout)

        # Results
        results_group = QGroupBox("📋 Результаты анализа")
        results_layout = QVBoxLayout()

        self.result_view = QTextEdit()
        self.result_view.setReadOnly(True)
        self.result_view.setMinimumHeight(300)
        self.result_view.setPlaceholderText(
            "Результаты анализа появятся здесь...\n\n"
            "1. Выберите модуль (WHOIS, Email, Social, Phone, DNS)\n"
            "2. Введите данные\n"
            "3. Нажмите «Начать анализ»"
        )
        results_layout.addWidget(self.result_view)

        # Export buttons
        export_layout = QHBoxLayout()
        self.export_html_btn = QPushButton("📊 Экспорт HTML")
        self.export_html_btn.setObjectName("secondBtn")
        self.export_html_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.export_html_btn.clicked.connect(lambda: self._export("html"))

        self.export_txt_btn = QPushButton("📄 Экспорт TXT")
        self.export_txt_btn.setObjectName("secondBtn")
        self.export_txt_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.export_txt_btn.clicked.connect(lambda: self._export("txt"))

        self.clear_btn = QPushButton("🗑️ Очистить")
        self.clear_btn.setObjectName("secondBtn")
        self.clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_btn.clicked.connect(self._clear_results)

        export_layout.addWidget(self.export_html_btn)
        export_layout.addWidget(self.export_txt_btn)
        export_layout.addWidget(self.clear_btn)
        export_layout.addStretch()
        results_layout.addLayout(export_layout)

        results_group.setLayout(results_layout)
        layout.addWidget(results_group, 1)

        # Status bar
        self.status_label = QLabel("⚡ OSINT Scraper • Только законные методы сбора данных")
        self.status_label.setStyleSheet("color: #666; font-size: 10px; padding: 2px;")
        layout.addWidget(self.status_label)

    def _switch_module(self, module: str):
        self.current_module = module
        for m, btn in self.module_btns.items():
            btn.setChecked(m == module)

        placeholders = {
            "WHOIS": "example.com",
            "Email": "user@example.com",
            "Social": "username",
            "Phone": "+1234567890",
            "DNS": "example.com",
        }
        self.input_field.setPlaceholderText(placeholders.get(module, "Введите данные..."))

    def _start_analysis(self):
        query = self.input_field.text().strip()
        if not query:
            QMessageBox.warning(self, "Ошибка", "Пожалуйста, введите данные для анализа")
            return

        if self.worker and self.worker.isRunning():
            QMessageBox.warning(self, "Занято", "Анализ уже выполняется. Подождите завершения.")
            return

        self.result_view.clear()
        self.progress.setValue(5)
        self.progress_label.setText("🔄 Подготовка...")
        self.analyze_btn.setEnabled(False)

        self.worker = AnalysisWorker(self.current_module, query)
        self.worker.progress.connect(lambda v, t: (self.progress.setValue(v), self.progress_label.setText(t)))
        self.worker.result_ready.connect(self._on_result)
        self.worker.finished.connect(lambda: self.analyze_btn.setEnabled(True))
        self.worker.start()

    def _on_result(self, text: str, data: dict):
        self.result_view.setText(text)
        self.current_data = data
        self.progress_label.setText("✅ Анализ завершён")

    def _clear_results(self):
        self.result_view.clear()
        self.current_data = {}
        self.progress.setValue(0)
        self.progress_label.setText("")

    def _export(self, fmt: str):
        text = self.result_view.toPlainText()
        if not text:
            QMessageBox.information(self, "Нет данных", "Нет результатов для экспорта")
            return

        query = self.current_data.get("email") or self.current_data.get("domain") or \
                self.current_data.get("username") or self.current_data.get("phone") or "report"
        safe_name = re.sub(r'[^\w\-_. ]', '_', str(query))[:30]
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        if fmt == "html":
            filepath, _ = QFileDialog.getSaveFileName(
                self, "Сохранить HTML", f"osint_report_{safe_name}_{timestamp}.html",
                "HTML (*.html)"
            )
            if filepath:
                self._export_html(filepath, text, query)
        else:
            filepath, _ = QFileDialog.getSaveFileName(
                self, "Сохранить TXT", f"osint_report_{safe_name}_{timestamp}.txt",
                "TXT (*.txt)"
            )
            if filepath:
                self._export_txt(filepath, text)

    def _export_html(self, filepath: str, text: str, query: str):
        module = self.current_data.get("module", "OSINT")
        html_content = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<title>OSINT Scraper — {html.escape(query)}</title>
<style>
body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #1a1b2e; color: #e0e0e0; padding: 30px; }}
h1 {{ color: #7c5cfc; border-bottom: 2px solid #7c5cfc; padding-bottom: 10px; }}
pre {{ background: #1e1f35; padding: 20px; border-radius: 8px; border: 1px solid #3a3d5c;
       font-family: 'Consolas', monospace; font-size: 13px; line-height: 1.5; }}
.footer {{ margin-top: 20px; color: #666; font-size: 11px; text-align: center; }}
</style>
</head>
<body>
<h1>🕵️ OSINT Scraper — {html.escape(module)}</h1>
<p><strong>Запрос:</strong> {html.escape(query)}</p>
<p><strong>Дата:</strong> {datetime.now():%Y-%m-%d %H:%M:%S}</p>
<pre>{html.escape(text)}</pre>
<div class="footer">Сгенерировано OSINT Scraper v1.0</div>
</body>
</html>"""
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(html_content)
            QMessageBox.information(self, "Сохранено", f"HTML отчёт сохранён:\n{filepath}")
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", f"Не удалось сохранить: {e}")

    def _export_txt(self, filepath: str, text: str):
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(text)
            QMessageBox.information(self, "Сохранено", f"TXT отчёт сохранён:\n{filepath}")
        except Exception as e:
            QMessageBox.critical(self, "Ошибка", f"Не удалось сохранить: {e}")


# ============================================================
#  ЗАПУСК
# ============================================================

def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = OSINTScraper()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
