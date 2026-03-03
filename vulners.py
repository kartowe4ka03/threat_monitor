# Представленный скрипт:


# Проверяет уязвимости через API Vulners

# Отбирает уязвимости с CVSS выше заданного значения

# Анализирует лог-файл

# Ищет IP с большим числом запросов

# Ищет слишком частые DNS-запросы

# Берёт API-ключ из переменной окружения




# Переменная окружения

# Linux / macOS:

# export VULNERS_API_KEY="your_api_key_here"

# Windows:

# setx VULNERS_API_KEY "your_api_key_here"








import os
import requests
import json
from collections import Counter

# ==========================
# НАСТРОЙКИ
# ==========================

CVSS_LIMIT = 7.0          # Порог критичности
IP_LIMIT = 10             # Сколько запросов от IP считаем подозрительным
DNS_LIMIT = 5             # Частота DNS-запросов

API_KEY = os.getenv("VULNERS_API_KEY")

# ==========================
# ФУНКЦИЯ ПОИСКА УЯЗВИМОСТЕЙ
# ==========================

def check_vulnerabilities(keyword):
    """
    Ищет уязвимости по ключевому слову
    и выводит только те, у которых CVSS >= CVSS_LIMIT
    """

    if not API_KEY:
        print("❌ Не задан VULNERS_API_KEY")
        return

    url = "https://vulners.com/api/v3/search/lucene/"
    headers = {"X-Api-Key": API_KEY}
    params = {
        "query": keyword,
        "size": 5
    }

    response = requests.get(url, headers=headers, params=params)
    data = response.json()

    print("\n🔎 Найденные критичные уязвимости:\n")

    for item in data.get("data", {}).get("search", []):
        source = item.get("_source", {})
        cvss = source.get("cvss", {}).get("score", 0)

        if cvss >= CVSS_LIMIT:
            print(f"ID: {source.get('id')}")
            print(f"CVSS: {cvss}")
            print(f"Название: {source.get('title')}")
            print("-" * 40)


# ==========================
# АНАЛИЗ ЛОГОВ
# ==========================

def analyze_logs(filename):
    """
    Анализирует лог-файл в формате JSON (1 строка = 1 событие)
    Ищет:
    - IP с большим количеством запросов
    - Частые DNS-запросы
    """

    ip_counter = Counter()
    dns_counter = Counter()

    with open(filename, "r") as file:
        for line in file:
            log = json.loads(line)

            # Считаем количество запросов от каждого IP
            ip = log.get("src_ip")
            if ip:
                ip_counter[ip] += 1

            # Считаем DNS-запросы
            if log.get("protocol") == "DNS":
                domain = log.get("query")
                if domain:
                    dns_counter[domain] += 1

    print("\n🚩 Подозрительные IP:\n")
    for ip, count in ip_counter.items():
        if count >= IP_LIMIT:
            print(f"{ip} → {count} запросов")

    print("\n📡 Частые DNS-запросы:\n")
    for domain, count in dns_counter.items():
        if count >= DNS_LIMIT:
            print(f"{domain} → {count} запросов")


# ==========================
# ГЛАВНАЯ ЧАСТЬ
# ==========================

if __name__ == "__main__":

    # Проверка уязвимостей
    check_vulnerabilities("openssl")

    # Анализ логов
    analyze_logs("logs.json")