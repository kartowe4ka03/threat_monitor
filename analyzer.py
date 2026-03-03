"""
Project's part name: analyzer.py
==================================================================
Модуль анализа угроз: работа с Vulners API, парсинг логов Suricata
и принятие решений о реагировании.

Содержит:
    - SuricataLogParser  — парсинг и первичный анализ eve.json
    - VulnersClient      — взаимодействие с Vulners API
    - ThreatAnalyzer     — оркестратор: объединяет данные из обоих
                           источников, выявляет угрозы и имитирует
                           меры реагирования
==================================================================
Project's author: Kovalev V.D. | МКБ-251
                  High School of Economics | Python Programming Course 2025-2026
"""

# =======================================
# Импорт необходимых зависимостей
# =======================================
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import pandas as pd
import requests

logger = logging.getLogger(__name__)

# ========================================================
# Типы данных для обработки:
# - логов Suricata;
# - возвращаемых результатов поиска Vulners API
# ========================================================
@dataclass
class SuricataAlert:
    """Структура одного события-алерта из лога Suricata."""

    timestamp: str # Дата, время, часовой пояс из записи
    src_ip: str # IP источника
    dest_ip: str # IP назначения
    dest_port: int # Порт назначения
    proto: str # Протокол
    signature: str # Сигнатура события-алерта (Сканирование портов и т. п.)
    category: str # Категорая события-алерта (Malware и т.п.)
    severity: int          # 1 — критично, 2 — высокий, 3 — средний
    action: str            # allowed / blocked
    signature_id: int # ID сигнатуры по Suricata


@dataclass
class Vulnerability:
    """Структура уязвимости, полученной из Vulners API."""

    vuln_id: str # CVE / Vulners ID
    title: str # Название уязвимости
    cvss_score: float # Показатель CVSS
    description: str # Описание
    published: str # timestamp публикации
    href: str # Ссылка на уязвимость


@dataclass
class ThreatEvent:
    """Результирующая запись об обнаруженной угрозе."""

    source: str # "suricata" или "vulners"
    threat_type: str # краткий тип угрозы
    description: str # Описание угрозы
    severity: str # "CRITICAL" / "HIGH" / "MEDIUM" / "LOW"
    src_ip: Optional[str] = None # IP источника
    cvss_score: Optional[float] = None # Показатель CVSS (Vulners API)
    action_taken: str = "" # Действие над угрозой/уязвимостью (имитация)
    raw_data: dict = field(default_factory=dict) # Исходные данные


# ===============================================
# Парсер логов Suricata
# ===============================================
class SuricataLogParser:
    """
    Загружает и разбирает файлы Suricata eve.json.

    Params:
        logs_dir (Path): Директория, содержащая один или несколько файлов eve.json.
        dns_flood_threshold (int): Количество DNS-запросов к одному домену, превышение которого
    считается подозрительным (возможный DNS-туннель или DGA).
        high_priority_categories (list[str]): Категории алертов, требующие немедленного реагирования.
    """

    def __init__(self, logs_dir: Path, dns_flood_threshold: int = 3,
                                       high_priority_categories: Optional[list] = None) -> None:
        self.logs_dir = logs_dir
        self.dns_flood_threshold = dns_flood_threshold
        self.high_priority_categories = high_priority_categories or [
            "A Network Trojan was Detected",
            "Malware Command and Control Activity Detected",
            "Attempted Administrator Privilege Gain",
        ]
        self._raw_events: list[dict] = []


    # ---------------------------------------------------------
    # Загрузка данных из лог-файла Suricata
    # ---------------------------------------------------------
    def load(self) -> None:
        """Считывает все eve.json-файлы из директории логов."""
        log_files = list(self.logs_dir.glob("*.json"))
        if not log_files:
            logger.warning("Лог-файлы не найдены в директории: %s", self.logs_dir)
            return

        for log_file in log_files:
            logger.info("Загружаем лог-файл: %s", log_file.name)
            with open(log_file, "r", encoding="utf-8") as fh:
                for line_no, line in enumerate(fh, start=1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                        self._raw_events.append(event)
                    except json.JSONDecodeError as exc:
                        logger.warning(
                            "Не удалось разобрать строку %d в %s: %s",
                            line_no, log_file.name, exc,
                        )

        logger.info("Загружено событий из логов: %d", len(self._raw_events))


    # ------------------------------------------------------------------
    # Вспомогательные методы (Преобразование числа в текстовый формат)
    # ------------------------------------------------------------------
    def _severity_label(self, severity_int: int) -> str:
        """Переводит числовой приоритет Suricata в текстовый уровень."""
        mapping = {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM"}
        return mapping.get(severity_int, "LOW")


    # -------------------------------------------------------
    # Анализ алертов в логах Suricata
    # -------------------------------------------------------
    def get_alerts(self) -> list[SuricataAlert]:
        """
        Возвращает список всех алертов из загруженных событий.

        Returns:
            list[SuricataAlert]: Список извлеченных событий-алертов из исходных логов
        """
        alerts: list[SuricataAlert] = []
        for event in self._raw_events:
            if event.get("event_type") != "alert":
                continue
            alert_data = event.get("alert", {})
            alerts.append(
                SuricataAlert(
                    timestamp=event.get("timestamp", ""),
                    src_ip=event.get("src_ip", "N/A"),
                    dest_ip=event.get("dest_ip", "N/A"),
                    dest_port=event.get("dest_port", 0),
                    proto=event.get("proto", "N/A"),
                    signature=alert_data.get("signature", "Unknown"),
                    category=alert_data.get("category", "Unknown"),
                    severity=alert_data.get("severity", 3),
                    action=alert_data.get("action", "allowed"),
                    signature_id=alert_data.get("signature_id", 0),
                )
            )
        logger.info("Извлечено алертов: %d", len(alerts))
        return alerts


    def get_suspicious_dns(self) -> dict[str, list[dict]]:
        """
        Находит DNS-запросы, которые повторяются чаще допустимого порога.

        Returns:
            dict[str,list[dict]]: Словарь {домен: [список событий]}
        """
        dns_events: dict[str, list[dict]] = {}
        for event in self._raw_events:
            if event.get("event_type") != "dns":
                continue
            dns_data = event.get("dns", {})
            if dns_data.get("type") != "query":
                continue
            rrname = dns_data.get("rrname", "")
            dns_events.setdefault(rrname, []).append(event)

        suspicious = {
            domain: events
            for domain, events in dns_events.items()
            if len(events) >= self.dns_flood_threshold
        }
        if suspicious:
            logger.warning(
                "Подозрительные DNS-запросы обнаружены для доменов: %s",
                list(suspicious.keys()),
            )
        return suspicious

    def to_dataframe(self) -> pd.DataFrame:
        """
        Преобразует все загруженные события в DataFrame для удобства
        дальнейшего анализа и визуализации.

        Returns:
            pd.DataFrame: Таблица со всеми загруженными событиями
        """
        alerts = self.get_alerts()
        if not alerts:
            return pd.DataFrame()

        records = [
            {
                "timestamp": a.timestamp,
                "src_ip": a.src_ip,
                "dest_ip": a.dest_ip,
                "dest_port": a.dest_port,
                "proto": a.proto,
                "signature": a.signature,
                "category": a.category,
                "severity_int": a.severity,
                "severity": self._severity_label(a.severity),
                "action": a.action,
                "signature_id": a.signature_id,
            }
            for a in alerts
        ]
        df = pd.DataFrame(records)
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
        return df


# =================================
# Клиент Vulners API
# =================================
class VulnersClient:
    """
    Обёртка над Vulners REST API v3.

    Params:
        api_key (str): Ключ API, полученный на https://vulners.com.
        cvss_threshold (float): Минимальный CVSS-балл для включения уязвимости в отчёт.
        request_timeout (int): Таймаут HTTP-запроса в секундах.

    Notes:
        Для нагрузочного тестирования или при отсутствии ключа API
    метод search() возвращает заглушку (см. метод _mock_response).
    """

    BASE_URL = "https://vulners.com/api/v3"

    def __init__(self, api_key: str, cvss_threshold: float = 7.0, request_timeout: int = 15) -> None:
        self.api_key = api_key
        self.cvss_threshold = cvss_threshold
        self.request_timeout = request_timeout
        self._session = requests.Session()
        self._session.headers.update({"Content-Type": "application/json"})


    # ------------------------------------------------------------------
    # Публичный интерфейс
    # ------------------------------------------------------------------
    def search(self, query: str, limit: int = 10) -> list[Vulnerability]:
        """
        Выполняет поиск уязвимостей по ключевому слову.

        Params:
            query (str): Поисковый запрос, например «Apache 2.4» или «CVE-2021».
            limit (int): Максимальное количество результатов.

        Returns:
            list[Vulnerability]: Список уязвимостей с CVSS >= cvss_threshold.
        """
        if not self.api_key or self.api_key == "YOUR_VULNERS_API_KEY_HERE":
            logger.warning(
                "VULNERS_API_KEY не задан — используется демонстрационный ответ."
            )
            return self._mock_response(query)

        url = f"{self.BASE_URL}/search/lucene/"

        headers = {
                    "X-Api-Key": self.api_key,
                    "Content-Type": "application/json"
        }

        payload = {
            "query": query,
            "size": limit,
        }

        try:
            response = self._session.post(url=url, 
                                          headers=headers,
                                          json=payload,
                                          timeout=self.request_timeout
                                          )
            
            response.raise_for_status()
            data = response.json()
        except requests.exceptions.Timeout:
            logger.error("Vulners API: превышен таймаут запроса (%d с).", self.request_timeout)
            return []
        except requests.exceptions.HTTPError as exc:
            logger.error("Vulners API HTTP-ошибка: %s", exc)
            return []
        except requests.exceptions.RequestException as exc:
            logger.error("Vulners API ошибка соединения: %s", exc)
            return []

        return self._parse_response(data)


    def get_cve_info(self, cve_id: str) -> Optional[Vulnerability]:
        """
        Возвращает подробную информацию об одной CVE.

        Params:
            cve_id (str): Идентификатор CVE, например «CVE-2021-44228».
        
        Returns:
            list[Vulnerability]|None: Список уязвимостей с CVSS >= cvss_threshold.
        
        Notes:
            Возвращаемый результат зависит от того, что вернет метод search
        """
        results = self.search(query=cve_id, limit=1)
        return results[0] if results else None


    # ------------------------------------------------------------------
    # Внутренние методы обработки
    # ------------------------------------------------------------------
    def _parse_response(self, data: dict) -> list[Vulnerability]:
        """Разбирает JSON-ответ Vulners API и фильтрует по CVSS."""
        vulnerabilities: list[Vulnerability] = []
        items = data.get("data", {}).get("search", [])

        for item in items:
            source = item.get("_source", {})
            cvss_info = source.get("cvss", {})
            score = float(cvss_info.get("score", 0.0))

            if score < self.cvss_threshold:
                continue  # Пропускаем незначительные уязвимости

            vulnerabilities.append(
                Vulnerability(
                    vuln_id=source.get("id", "N/A"),
                    title=source.get("title", "No title"),
                    cvss_score=score,
                    description=source.get("description", "")[:300],
                    published=source.get("published", "N/A"),
                    href=source.get("href", ""),
                )
            )

        logger.info(
            "Vulners: найдено %d уязвимостей с CVSS >= %.1f",
            len(vulnerabilities), self.cvss_threshold,
        )
        return vulnerabilities


    def _mock_response(self, query: str) -> list[Vulnerability]:
        """
        Демонстрационные данные для работы без реального API-ключа.
        Имитирует результаты поиска по теме «network security».
        """
        mock_data = [
            Vulnerability(
                vuln_id="CVE-2021-44228",
                title="Apache Log4j2 Remote Code Execution (Log4Shell)",
                cvss_score=10.0,
                description=(
                    "Критическая уязвимость в Apache Log4j2 позволяет удалённому "
                    "злоумышленнику выполнить произвольный код через специально "
                    "сформированные запросы журналирования."
                ),
                published="2021-12-10T00:00:00",
                href="https://vulners.com/cve/CVE-2021-44228",
            ),
            Vulnerability(
                vuln_id="CVE-2017-0144",
                title="Microsoft Windows SMBv1 Remote Code Execution (EternalBlue)",
                cvss_score=9.3,
                description=(
                    "Уязвимость в реализации SMBv1 позволяет удалённым атакующим "
                    "выполнять произвольный код через специально созданные пакеты. "
                    "Использовалась в атаках WannaCry и NotPetya."
                ),
                published="2017-03-14T00:00:00",
                href="https://vulners.com/cve/CVE-2017-0144",
            ),
            Vulnerability(
                vuln_id="CVE-2023-23397",
                title="Microsoft Outlook Elevation of Privilege Vulnerability",
                cvss_score=9.8,
                description=(
                    "Критическая уязвимость нулевого клика в Microsoft Outlook, "
                    "позволяющая похитить NTLM-хеш пользователя без взаимодействия."
                ),
                published="2023-03-14T00:00:00",
                href="https://vulners.com/cve/CVE-2023-23397",
            ),
            Vulnerability(
                vuln_id="CVE-2022-30190",
                title="Microsoft Windows MSDT Remote Code Execution (Follina)",
                cvss_score=7.8,
                description=(
                    "Уязвимость в инструменте диагностики поддержки Microsoft Windows "
                    "(MSDT), эксплуатируемая через документы Office без macros."
                ),
                published="2022-06-01T00:00:00",
                href="https://vulners.com/cve/CVE-2022-30190",
            ),
            Vulnerability(
                vuln_id="CVE-2021-26855",
                title="Microsoft Exchange Server SSRF (ProxyLogon)",
                cvss_score=9.8,
                description=(
                    "Server-Side Request Forgery в Microsoft Exchange Server, позволяющая "
                    "обойти аутентификацию и выполнить код с привилегиями SYSTEM."
                ),
                published="2021-03-02T00:00:00",
                href="https://vulners.com/cve/CVE-2021-26855",
            ),
        ]

        # Фильтруем по порогу CVSS даже для мок-данных
        return [v for v in mock_data if v.cvss_score >= self.cvss_threshold]


# =============================================================
# Координатор анализа угроз
# =============================================================
class ThreatAnalyzer:
    """
    Центральный компонент: объединяет данные Suricata и Vulners,
    выявляет угрозы и имитирует меры реагирования.

    Params:
        log_parser (SuricataLogParser): Парсер логов Suricata
        vulners_client (VulnersClient): Класс-обёртка над Vulners REST API v3.
        high_priority_categories (list[str]): Категории, при обнаружении 
    которых будет имитирована блокировка.
        vulners_search_query (str): Поисковый запрос для получения уязвимостей из Vulners.
        notify_telegram (bool): Если True — при обнаружении CRITICAL угрозы будет отправлено
    уведомление в Telegram (требует заполненных переменных окружения).
        telegram_token (str): Токен бота (получить у @BotFather)
        telegram_chat_id (str): ID чата/канала для уведомлений
    """

    def __init__(self, log_parser: SuricataLogParser, vulners_client: VulnersClient,
                 high_priority_categories: Optional[list] = None,
                 vulners_search_query: str = "network intrusion remote code execution",
                 notify_telegram: bool = False,
                 telegram_token: str = "",
                 telegram_chat_id: str = "") -> None:
        
        self.log_parser = log_parser
        self.vulners_client = vulners_client
        self.high_priority_categories = high_priority_categories or [
            "A Network Trojan was Detected",
            "Malware Command and Control Activity Detected",
            "Attempted Administrator Privilege Gain",
        ]
        self.vulners_search_query = vulners_search_query
        self.notify_telegram = notify_telegram
        self.telegram_token = telegram_token
        self.telegram_chat_id = telegram_chat_id

        self.threat_events: list[ThreatEvent] = []
        self.blocked_ips: set[str] = set()
        self.suricata_df: pd.DataFrame = pd.DataFrame()
        self.vulnerabilities: list[Vulnerability] = []


    # =========================================
    # Основной pipeline парсера-анализатора
    # =========================================
    def run(self) -> None:
        """
        Запускает полный цикл анализа:
        1. Загрузка и разбор логов Suricata.
        2. Получение уязвимостей из Vulners API.
        3. Выявление угроз.
        4. Реагирование.
        """
        logger.info("=== Запуск анализа угроз ===")

        # Шаг 1: Suricata
        self.log_parser.load()
        self.suricata_df = self.log_parser.to_dataframe()
        self._analyze_suricata()

        # Шаг 2: Vulners
        logger.info("Запрос к Vulners API по теме: '%s'", self.vulners_search_query)
        self.vulnerabilities = self.vulners_client.search(self.vulners_search_query)
        self._analyze_vulners()

        # Шаг 3: Реагирование
        self._respond_to_threats()

        logger.info(
            "=== Анализ завершён. Угроз выявлено: %d ===",
            len(self.threat_events),
        )


    # ------------------------------------------------------------------
    # Анализ данных Suricata
    # ------------------------------------------------------------------
    def _severity_label(self, severity_int: int) -> str:
        """Числовой приоритет Suricata → текстовая метка угрозы."""
        return {1: "CRITICAL", 2: "HIGH", 3: "MEDIUM"}.get(severity_int, "LOW")


    def _analyze_suricata(self) -> None:
        """
        Анализирует алерты Suricata и подозрительный DNS-трафик.
        Заполняет self.threat_events.
        """
        alerts = self.log_parser.get_alerts()
        for alert in alerts:
            severity = self._severity_label(alert.severity)
            self.threat_events.append(
                ThreatEvent(
                    source="suricata",
                    threat_type=alert.category,
                    description=(
                        f"[{alert.action.upper()}] {alert.signature} | "
                        f"{alert.src_ip} → {alert.dest_ip}:{alert.dest_port}"
                    ),
                    severity=severity,
                    src_ip=alert.src_ip,
                    action_taken="",
                    raw_data={
                        "timestamp": alert.timestamp,
                        "signature": alert.signature,
                        "category": alert.category,
                        "action": alert.action,
                        "src_ip": alert.src_ip,
                        "dest_ip": alert.dest_ip,
                        "dest_port": alert.dest_port,
                    },
                )
            )

        # Анализ DNS-флуда
        suspicious_dns = self.log_parser.get_suspicious_dns()
        for domain, events in suspicious_dns.items():
            src_ips = list({e.get("src_ip", "N/A") for e in events})
            self.threat_events.append(
                ThreatEvent(
                    source="suricata",
                    threat_type="Suspicious DNS Activity",
                    description=(
                        f"Подозрительный DNS-трафик: {len(events)} запросов "
                        f"к домену '{domain}' от {src_ips}"
                    ),
                    severity="HIGH",
                    src_ip=src_ips[0] if src_ips else None,
                    raw_data={"domain": domain, "count": len(events), "src_ips": src_ips},
                )
            )


    # ------------------------------------------------------------------
    # Анализ данных Vulners
    # ------------------------------------------------------------------
    def _analyze_vulners(self) -> None:
        """
        Добавляет в self.threat_events записи об уязвимостях из Vulners.
        """
        for vuln in self.vulnerabilities:
            if vuln.cvss_score >= 9.0:
                severity = "CRITICAL"
            elif vuln.cvss_score >= 7.0:
                severity = "HIGH"
            else:
                severity = "MEDIUM"

            self.threat_events.append(
                ThreatEvent(
                    source="vulners",
                    threat_type="Known Vulnerability",
                    description=(
                        f"{vuln.vuln_id}: {vuln.title} | CVSS: {vuln.cvss_score}"
                    ),
                    severity=severity,
                    cvss_score=vuln.cvss_score,
                    raw_data={
                        "vuln_id": vuln.vuln_id,
                        "title": vuln.title,
                        "cvss_score": vuln.cvss_score,
                        "description": vuln.description,
                        "published": vuln.published,
                        "href": vuln.href,
                    },
                )
            )


    # ------------------------------------------------------------------
    # Реагирование на угрозы
    # ------------------------------------------------------------------
    def _respond_to_threats(self) -> None:
        """
        Имитирует меры реагирования для каждой выявленной угрозы.

        Логика:
        - CRITICAL + источник Suricata → «блокировка» IP (имитация).
        - HIGH + подозрительный DNS → предупреждение и «блокировка» домена.
        - Vulners CRITICAL → уведомление об уязвимости.
        - При наличии токена Telegram — отправка уведомлений.
        """
        print("\n" + "=" * 70)
        print("  ОТЧЁТ О РЕАГИРОВАНИИ НА УГРОЗЫ")
        print("=" * 70)

        for event in self.threat_events:
            action = self._decide_action(event)
            event.action_taken = action

            # Вывод в консоль
            marker = "🔴" if event.severity == "CRITICAL" else (
                "🟠" if event.severity == "HIGH" else "🟡"
            )
            print(f"\n{marker} [{event.severity}] {event.source.upper()}")
            print(f"   Тип   : {event.threat_type}")
            print(f"   Описание: {event.description}")
            print(f"   Действие: {action}")

            # Телеграм-уведомление для критических угроз
            if (
                self.notify_telegram
                and event.severity == "CRITICAL"
                and self.telegram_token
                and self.telegram_chat_id
            ):
                self._send_telegram_notification(event)

        print("\n" + "=" * 70)
        print(f"  Итого угроз: {len(self.threat_events)}")
        print(f"  Заблокировано IP: {len(self.blocked_ips)}")
        print("=" * 70 + "\n")

    def _decide_action(self, event: ThreatEvent) -> str:
        """
        Определяет и «выполняет» действие для конкретной угрозы.

        Params:
            event (ThreatEvent): Событие, для которого требуется определить действие

        Returns:
            str: Текстовое описание принятой меры.
        """
        # Блокировка IP при критических/высоких алертах Suricata
        if event.source == "suricata" and event.severity in ("CRITICAL", "HIGH"):
            if event.src_ip and event.src_ip not in self.blocked_ips:
                self.blocked_ips.add(event.src_ip)
                logger.warning(
                    "[ИМИТАЦИЯ] Блокировка IP: %s (угроза: %s)",
                    event.src_ip, event.threat_type,
                )
                return f"[ИМИТАЦИЯ] IP {event.src_ip} добавлен в блок-лист"
            elif event.src_ip in self.blocked_ips:
                return f"IP {event.src_ip} уже заблокирован"

        # Уведомление для уязвимостей Vulners
        if event.source == "vulners":
            if event.severity == "CRITICAL":
                logger.critical(
                    "Критическая уязвимость! %s — требуется немедленный патчинг.",
                    event.description,
                )
                return "Уведомление: требуется НЕМЕДЛЕННЫЙ патчинг систем"
            return "Уведомление: запланировать обновление безопасности"

        # Прочие события
        return "Событие зафиксировано, мониторинг продолжается"


    # ------------------------------------------------------------------
    # Telegram-уведомление (опционально)
    # ------------------------------------------------------------------
    def _send_telegram_notification(self, event: ThreatEvent) -> None:
        """
        Отправляет уведомление о критической угрозе в Telegram.

        Params:
            event (ThreatEvent): Событие, о котором нужно уведомить.
        """
        text = (
            f"🚨 *КРИТИЧЕСКАЯ УГРОЗА* 🚨\n"
            f"*Источник*: {event.source}\n"
            f"*Тип*: {event.threat_type}\n"
            f"*Описание*: {event.description}\n"
            f"*Действие*: {event.action_taken}"
        )
        url = f"https://api.telegram.org/bot{self.telegram_token}/sendMessage"
        payload = {
            "chat_id": self.telegram_chat_id,
            "text": text,
            "parse_mode": "Markdown",
        }
        try:
            resp = requests.post(url, json=payload, timeout=10)
            resp.raise_for_status()
            logger.info("Telegram-уведомление отправлено для: %s", event.threat_type)
        except requests.RequestException as exc:
            logger.error("Не удалось отправить Telegram-уведомление: %s", exc)


    # ------------------------------------------------------------------
    # Экспорт результатов
    # ------------------------------------------------------------------
    def get_threats_dataframe(self) -> pd.DataFrame:
        """
        Возвращает все выявленные угрозы в виде DataFrame.

        Returns:
            pd.DataFrame: Датафрейм выявленных угроз
        """
        if not self.threat_events:
            return pd.DataFrame()

        records = [
            {
                "source": e.source,
                "threat_type": e.threat_type,
                "severity": e.severity,
                "description": e.description,
                "src_ip": e.src_ip or "",
                "cvss_score": e.cvss_score or "",
                "action_taken": e.action_taken,
            }
            for e in self.threat_events
        ]
        return pd.DataFrame(records)


    def get_summary(self) -> dict:
        """
        Формирует итоговую сводку для включения в JSON-отчёт.

        Returns:
            dict: Итоговая сводка по угрозам 
        """
        severity_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for e in self.threat_events:
            severity_counts[e.severity] = severity_counts.get(e.severity, 0) + 1

        ip_counts: dict[str, int] = {}
        for e in self.threat_events:
            if e.src_ip:
                ip_counts[e.src_ip] = ip_counts.get(e.src_ip, 0) + 1

        top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:5]

        return {
            "total_threats": len(self.threat_events),
            "severity_distribution": severity_counts,
            "blocked_ips": list(self.blocked_ips),
            "top_source_ips": [{"ip": ip, "count": cnt} for ip, cnt in top_ips],
            "vulners_vulnerabilities": len(self.vulnerabilities),
            "suricata_alerts": len(
                [e for e in self.threat_events if e.source == "suricata"]
            ),
        }