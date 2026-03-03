# 🛡️ Автоматизированный мониторинг и реагирование на угрозы

Итоговое домашнее задание по дисциплине «Программирование на Python».  
Темы 7–14 | Преподаватели: Денис Алмакаев, Дарья Погудина.  
Автор работы: Ковалев Всеволод Дмитриевич | МКБ-251

## Описание работы скрипта

Проект реализует простой инструмент анализа угроз на Python, который:

1. **Собирает данные** из двух источников:
   - **Suricata eve.json** — события сетевой безопасности (алерты, DNS-запросы).
   - **Vulners API** — база уязвимостей с CVSS-оценками.

2. **Анализирует данные**:
   - Парсит лог-файлы Suricata, извлекает алерты и выявляет подозрительный DNS-трафик (флуд/туннелирование).
   - Запрашивает Vulners API и фильтрует уязвимости по заданному порогу CVSS (по умолчанию ≥ 7.0).

3. **Реагирует на угрозы** (имитация):
   - При обнаружении `CRITICAL`/`HIGH` алертов Suricata — имитирует блокировку IP-адреса (вывод в консоль и лог).
   - При обнаружении критических уязвимостей Vulners — выводит уведомление о необходимости патчинга.
   - Опционально: отправляет сообщение в Telegram-канал.

4. **Сохраняет результаты**:
   - `threat_report.json` — полный отчёт с деталями каждой угрозы.
   - `threat_report.csv` — табличный отчёт для последующего анализа.
   - `severity_distribution.png` — круговая диаграмма угроз по критичности.
   - `top_source_ips.png` — топ IP-адресов-источников угроз.
   - `cvss_scores.png` — столбчатая диаграмма уязвимостей по CVSS.
   - `threat_timeline.png` — временнáя шкала алертов Suricata.

---

## Структура проекта

```
threat_monitor/
├── logs/                   # Лог-файлы Suricata (eve.json)
│   └── eve.json
├── reports_output/         # Генерируется автоматически
│   ├── threat_report.json
│   ├── threat_report.csv
│   ├── severity_distribution.png
│   ├── top_source_ips.png
│   ├── cvss_scores.png
│   └── threat_timeline.png
├── .env                    # Переменные окружения (не публиковать!)
├── .env.example            # Шаблон .env для новых участников
├── .gitignore
├── main.py                 # Точка входа
├── analyzer.py             # Парсер логов, Vulners клиент, ThreatAnalyzer
├── reports.py              # Генерация отчётов и графиков
└── README.md
```

---

## Установка и запуск

### 1. Клонировать репозиторий

```bash
git clone https://github.com/kartowe4ka03/threat_monitor.git
cd threat_monitor
```

### 2. Создать виртуальное окружение

```bash
python -m venv venv
# Linux/macOS:
source venv/bin/activate
# Windows:
venv\Scripts\activate
```

### 3. Установить зависимости

```bash
pip install requests pandas matplotlib python-dotenv
# Опционально для улучшенных графиков:
pip install seaborn
```

### 4. Настроить .env

Скопируйте шаблон и заполните значения:

```bash
cp .env.example .env
```

Минимально необходимые настройки в `.env`:

```ini
VULNERS_API_KEY=ваш_ключ_api  # https://vulners.com
```

> **Без ключа API** скрипт запустится в демонстрационном режиме с мок-данными.

### 5. Запустить

```bash
python main.py
```

---

## Переменные окружения (.env)

| Переменная | Описание | Значение по умолчанию |
|---|---|---|
| `VULNERS_API_KEY` | Ключ API Vulners | — |
| `CVSS_CRITICAL_THRESHOLD` | Порог CVSS для признания угрозы | `7.0` |
| `DNS_FLOOD_THRESHOLD` | Порог DNS-запросов (флуд) | `3` |
| `HIGH_PRIORITY_CATEGORIES` | Категории для немедленного реагирования | см. `.env` |
| `LOGS_DIR` | Директория логов Suricata | `logs` |
| `REPORTS_DIR` | Директория для отчётов | `reports_output` |
| `TELEGRAM_BOT_TOKEN` | Токен Telegram-бота (опц.) | — |
| `TELEGRAM_CHAT_ID` | ID чата для уведомлений (опц.) | — |
| `LOG_LEVEL` | Уровень логирования (DEBUG, INFO, WARNING, ERROR, CRITICAL) | `INFO` |

---

## Модули

### `main.py`
Точка входа. Настраивает `logging` (вывод в консоль + файл `threat_monitor.log`), загружает `.env` через `python-dotenv`, инициализирует все компоненты и запускает pipeline анализа.

### `analyzer.py`
Содержит три ключевых класса:
- **`SuricataLogParser`** — загружает `eve.json`, извлекает алерты и подозрительный DNS-трафик, строит `DataFrame`.
- **`VulnersClient`** — выполняет HTTP-запросы к Vulners API, фильтрует уязвимости по CVSS. При отсутствии ключа — возвращает демо-данные.
- **`ThreatAnalyzer`** — оркестратор: объединяет данные из обоих источников, формирует список `ThreatEvent`, имитирует реагирование.

### `reports.py`
Класс **`ReportGenerator`** — сохраняет JSON/CSV-отчёты и строит 4 типа графиков с помощью `matplotlib`.
