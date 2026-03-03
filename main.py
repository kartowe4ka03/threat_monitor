"""
Project's part name: main.py
=============================================================================
Точка входа проекта «Автоматизированный мониторинг и реагирование на угрозы».

Выполняет:
    1. Настройку модуля logging (stdout + файл).
    2. Загрузку конфигурации из файла .env.
    3. Инициализацию компонентов: SuricataLogParser, VulnersClient,
       ThreatAnalyzer, ReportGenerator.
    4. Запуск полного цикла анализа.
    5. Сохранение отчётов и графиков.

Запуск:
    python main.py

Требования:
    pip install requests pandas matplotlib python-dotenv
=============================================================================
Project's author: Kovalev V.D. | МКБ-251
                  High School of Economics | Python Programming Course 2025-2026
"""

# =======================================
# Импорт необходимых зависимостей
# =======================================
import logging
import os
import sys
from pathlib import Path

# python-dotenv для безопасной загрузки переменных из .env
try:
    from dotenv import load_dotenv
except ImportError:
    print(
        "[ОШИБКА] Библиотека python-dotenv не установлена.\n"
        "Выполните: pip install python-dotenv",
        file=sys.stderr,
    )
    sys.exit(1)

from analyzer import SuricataLogParser, VulnersClient, ThreatAnalyzer
from reports import ReportGenerator


# ---------------------------------------------
# Константы
# ---------------------------------------------
PROJECT_ROOT = Path(__file__).parent.resolve()
LOG_FILE = PROJECT_ROOT / "threat_monitor.log"
ENV_FILE = PROJECT_ROOT / ".env"


# ======================================================================
# Настройка логирования
# ======================================================================
def setup_logging(log_level: str = "INFO") -> None:
    """
    Конфигурирует корневой логгер: вывод в stdout и в файл одновременно.

    Params:
        log_level (str): Уровень логирования (DEBUG, INFO, WARNING, ERROR, CRITICAL).
    """
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    root_logger = logging.getLogger()
    root_logger.setLevel(numeric_level)

    # Обработчик вывода в консоль
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    console_handler.setLevel(numeric_level)

    # Обработчик записи в файл
    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setFormatter(formatter)
    file_handler.setLevel(logging.DEBUG)  # В файл пишем всё, включая DEBUG

    root_logger.addHandler(console_handler)
    root_logger.addHandler(file_handler)


# =============================================================
# Загрузка конфигурации
# =============================================================
def load_config() -> dict:
    """
    Загружает конфигурацию из .env-файла и переменных окружения.

    Returns
        dict: Словарь с параметрами конфигурации.

    Raises:
        SystemExit: Если .env-файл отсутствует (с предупреждением, но без аварийного выхода).
    """
    logger = logging.getLogger(__name__)

    if ENV_FILE.exists():
        load_dotenv(dotenv_path=ENV_FILE)
        logger.info("Конфигурация загружена из: %s", ENV_FILE)
    else:
        logger.warning(
            "Файл .env не найден (%s). "
            "Используются переменные окружения системы (если заданы).",
            ENV_FILE,
        )


    def _get_float(key: str, default: float) -> float:
        try:
            return float(os.environ.get(key, default))
        except ValueError:
            logger.warning("Некорректное значение %s, используется %.1f", key, default)
            return default


    def _get_int(key: str, default: int) -> int:
        try:
            return int(os.environ.get(key, default))
        except ValueError:
            logger.warning("Некорректное значение %s, используется %d", key, default)
            return default

    # Парсим список категорий из строки, разделённой запятыми
    raw_categories = os.environ.get(
        "HIGH_PRIORITY_CATEGORIES",
        "A Network Trojan was Detected,"
        "Malware Command and Control Activity Detected,"
        "Attempted Administrator Privilege Gain",
    )
    high_priority_categories = [c.strip() for c in raw_categories.split(",") if c.strip()]

    config = {
        # Vulners
        "vulners_api_key": os.environ.get("VULNERS_API_KEY", ""),
        "cvss_threshold": _get_float("CVSS_CRITICAL_THRESHOLD", 7.0),
        # Suricata
        "logs_dir": PROJECT_ROOT / os.environ.get("LOGS_DIR", "logs"),
        "dns_flood_threshold": _get_int("DNS_FLOOD_THRESHOLD", 3),
        "high_priority_categories": high_priority_categories,
        # Отчёты
        "reports_dir": PROJECT_ROOT / os.environ.get("REPORTS_DIR", "reports_output"),
        # Telegram (опционально)
        "telegram_token": os.environ.get("TELEGRAM_BOT_TOKEN", ""),
        "telegram_chat_id": os.environ.get("TELEGRAM_CHAT_ID", ""),
        # Логирование
        "log_level": os.environ.get("LOG_LEVEL", "INFO"),
    }

    logger.debug("Конфигурация: %s", {k: v for k, v in config.items() if "key" not in k and "token" not in k})
    return config


# =================================================================
# Главная функция
# =================================================================
def main() -> None:
    """
    Точка входа программы. Управляет полным жизненным циклом анализа:

    1. Инициализация логирования и конфигурации.
    2. Создание парсера логов Suricata.
    3. Создание клиента Vulners API.
    4. Запуск ThreatAnalyzer (анализ + реагирование).
    5. Генерация отчётов и графиков через ReportGenerator.
    """
    # Предварительная настройка логирования (до загрузки .env)
    setup_logging("INFO")
    logger = logging.getLogger(__name__)

    logger.info("Старт системы мониторинга угроз")
    logger.info("Проект: %s", PROJECT_ROOT)

    # Загрузка конфигурации
    config = load_config()

    # Переинициализируем логирование с уровнем из конфига
    for handler in logging.root.handlers[:]:
        logging.root.removeHandler(handler)
    setup_logging(config["log_level"])

    # ------------------------------------------------------------------
    # Проверка наличия директории логов
    # ------------------------------------------------------------------
    logs_dir: Path = config["logs_dir"]
    if not logs_dir.exists():
        logger.warning(
            "Директория логов не найдена: %s. Создаём пустую.", logs_dir
        )
        logs_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Инициализация компонентов
    # ------------------------------------------------------------------
    log_parser = SuricataLogParser(
        logs_dir=logs_dir,
        dns_flood_threshold=config["dns_flood_threshold"],
        high_priority_categories=config["high_priority_categories"],
    )

    vulners_client = VulnersClient(
        api_key=config["vulners_api_key"],
        cvss_threshold=config["cvss_threshold"],
    )

    use_telegram = bool(config["telegram_token"] and config["telegram_chat_id"])
    if use_telegram:
        logger.info("Telegram-уведомления включены.")

    analyzer = ThreatAnalyzer(
        log_parser=log_parser,
        vulners_client=vulners_client,
        high_priority_categories=config["high_priority_categories"],
        vulners_search_query="openssl", # !!!
        notify_telegram=use_telegram,
        telegram_token=config["telegram_token"],
        telegram_chat_id=config["telegram_chat_id"],
    )

    report_gen = ReportGenerator(output_dir=config["reports_dir"])

    # ------------------------------------------------------------------
    # Запуск анализа
    # ------------------------------------------------------------------
    analyzer.run()

    # ------------------------------------------------------------------
    # Формирование отчётов
    # ------------------------------------------------------------------
    logger.info("Формируем отчёты и графики...")

    summary = analyzer.get_summary()
    threats_df = analyzer.get_threats_dataframe()

    artifacts = report_gen.generate_all(
        summary=summary,
        threat_events=analyzer.threat_events,
        threats_df=threats_df,
        vulnerabilities=analyzer.vulnerabilities,
        suricata_df=analyzer.suricata_df,
    )

    # ------------------------------------------------------------------
    # Финальная статистика
    # ------------------------------------------------------------------
    logger.info("=" * 60)
    logger.info("ИТОГО:")
    logger.info("  Угроз выявлено    : %d", summary["total_threats"])
    logger.info("  Suricata-алертов  : %d", summary["suricata_alerts"])
    logger.info("  Уязвимостей       : %d", summary["vulners_vulnerabilities"])
    logger.info("  Заблокировано IP  : %d", len(summary["blocked_ips"]))
    logger.info(
        "  Файл лога         : %s",
        LOG_FILE,
    )
    created_artifacts = [str(p) for p in artifacts.values() if p]
    logger.info("  Артефактов создано: %d", len(created_artifacts))
    logger.info("=" * 60)
    logger.info("Работа системы завершена успешно.")


# ==========================
# Запуск
# ==========================
if __name__ == "__main__":
    main()
