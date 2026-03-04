"""
Project's part name: reports.py
========================================================================
Модуль формирования отчётов и визуализации результатов анализа угроз.

Содержит:
    - ReportGenerator — экспорт данных в JSON/CSV и построение графиков.

Зависимости: pandas, matplotlib, json, pathlib.
========================================================================
Project's author: Kovalev V.D. | МКБ-251
                  High School of Economics | Python Programming Course 2025-2026
"""

# =======================================
# Импорт необходимых зависимостей
# =======================================
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import matplotlib
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import pandas as pd

# Установка использования бэкенда без графического интерфейса для серверных окружений
matplotlib.use("Agg")

logger = logging.getLogger(__name__)

# Цветовая палитра по уровням критичности
SEVERITY_COLORS = {
    "CRITICAL": "#D32F2F",   # Красный
    "HIGH": "#F57C00",       # Оранжевый
    "MEDIUM": "#FBC02D",     # Жёлтый
    "LOW": "#388E3C",        # Зелёный
}


class ReportGenerator:
    """
    Генерирует итоговые отчёты и графики по результатам анализа угроз.

    Params:
        output_dir (Path): Директория для сохранения всех артефактов отчёта.
    """

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)


    # ---------------------------------------
    # Экспорт данных
    # ---------------------------------------
    def save_json_report(self, summary: dict, threat_events: list, filename: str = "threat_report.json") -> Path:
        """
        Сохраняет полный отчёт в формате JSON.

        Params:
            summary (dict): Сводная информация (из ThreatAnalyzer.get_summary()).
            threat_events (list): Список объектов ThreatEvent.
            filename (str): Имя выходного файла.

        Returns:
            output_path (Path): Путь к сохранённому файлу.
        """
        report = {
            "generated_at": datetime.now(tz=timezone.utc).isoformat(),
            "summary": summary,
            "threats": [
                {
                    "source": e.source,
                    "threat_type": e.threat_type,
                    "severity": e.severity,
                    "description": e.description,
                    "src_ip": e.src_ip,
                    "cvss_score": e.cvss_score,
                    "action_taken": e.action_taken,
                    "raw_data": e.raw_data,
                }
                for e in threat_events
            ],
        }

        output_path = self.output_dir / filename
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, ensure_ascii=False, indent=2)

        logger.info("JSON-отчёт сохранён: %s", output_path)
        return output_path


    def save_csv_report(self, threats_df: pd.DataFrame, filename: str = "threat_report.csv") -> Optional[Path]:
        """
        Сохраняет табличный отчёт в формате CSV.

        Params:
            threats_df (pd.DataFrame): DataFrame с угрозами (из ThreatAnalyzer.get_threats_dataframe()).
            filename  (str): Имя выходного файла.

        Returns:
            Path | None
        """
        if threats_df.empty:
            logger.warning("DataFrame пуст — CSV-отчёт не сохранён.")
            return None

        output_path = self.output_dir / filename
        threats_df.to_csv(output_path, index=False, encoding="utf-8-sig")
        logger.info("CSV-отчёт сохранён: %s", output_path)
        return output_path


    # ------------------------------------------------------------------
    # Визуализация
    # ------------------------------------------------------------------
    def plot_severity_distribution(self, summary: dict, filename: str = "severity_distribution.png") -> Optional[Path]:
        """
        Строит круговую диаграмму распределения угроз по критичности.

        Params:
            summary (dict): Сводная информация (должен содержать ключ severity_distribution).
            filename (str): Имя выходного файла.

        Returns:
            Path | None
        """
        severity_data = summary.get("severity_distribution", {})
        # Оставляем только ненулевые значения
        data = {k: v for k, v in severity_data.items() if v > 0}
        if not data:
            logger.warning("Нет данных для построения диаграммы критичности.")
            return None

        labels = list(data.keys())
        values = list(data.values())
        colors = [SEVERITY_COLORS.get(label, "#9E9E9E") for label in labels]

        fig, ax = plt.subplots(figsize=(7, 7))
        wedges, texts, autotexts = ax.pie(
            values,
            labels=labels,
            colors=colors,
            autopct="%1.1f%%",
            startangle=140,
            pctdistance=0.82,
            wedgeprops={"edgecolor": "white", "linewidth": 2},
        )

        for text in autotexts:
            text.set_fontsize(11)
            text.set_fontweight("bold")
            text.set_color("white")

        ax.set_title(
            "Распределение угроз по уровню критичности",
            fontsize=14,
            fontweight="bold",
            pad=20,
        )

        # Добавляем легенду с абсолютными значениями
        legend_labels = [f"{lbl}: {val}" for lbl, val in zip(labels, values)]
        ax.legend(
            wedges,
            legend_labels,
            title="Уровень / Количество",
            loc="lower center",
            bbox_to_anchor=(0.5, -0.1),
            ncol=2,
            fontsize=10,
        )

        plt.tight_layout()
        output_path = self.output_dir / filename
        plt.savefig(output_path, dpi=150, bbox_inches="tight")
        plt.close(fig)

        logger.info("График (severity) сохранён: %s", output_path)
        return output_path


    def plot_top_source_ips(self, summary: dict, filename: str = "top_source_ips.png") -> Optional[Path]:
        """
        Строит горизонтальную столбчатую диаграмму топ-5 IP-адресов
        по числу инцидентов.

        Params:
            summary (dict): Итоговая сводка по угрозам.
            filename (str): Имя выходного файла.

        Returns:
            Path | None
        """
        top_ips = summary.get("top_source_ips", [])
        if not top_ips:
            logger.warning("Нет данных о IP-адресах для построения графика.")
            return None

        ips = [item["ip"] for item in top_ips]
        counts = [item["count"] for item in top_ips]

        # Определяем цвет баров: заблокированные — красные, прочие — синие
        blocked = set(summary.get("blocked_ips", []))
        bar_colors = ["#D32F2F" if ip in blocked else "#1976D2" for ip in ips]

        fig, ax = plt.subplots(figsize=(9, 5))
        bars = ax.barh(ips, counts, color=bar_colors, edgecolor="white", height=0.6)

        # Подписи значений справа от баров
        for bar, count in zip(bars, counts):
            ax.text(
                bar.get_width() + 0.05,
                bar.get_y() + bar.get_height() / 2,
                str(count),
                va="center",
                ha="left",
                fontsize=11,
                fontweight="bold",
            )

        ax.set_xlabel("Количество инцидентов", fontsize=11)
        ax.set_title(
            "Топ источников угроз (IP-адреса)",
            fontsize=14,
            fontweight="bold",
            pad=15,
        )
        ax.xaxis.set_major_locator(ticker.MaxNLocator(integer=True))
        ax.invert_yaxis()  # Наибольшее значение сверху

        # Легенда
        from matplotlib.patches import Patch
        legend_elements = [
            Patch(facecolor="#D32F2F", label="Заблокирован"),
            Patch(facecolor="#1976D2", label="Активен"),
        ]
        ax.legend(handles=legend_elements, loc="lower right", fontsize=9)

        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        plt.tight_layout()

        output_path = self.output_dir / filename
        plt.savefig(output_path, dpi=150, bbox_inches="tight")
        plt.close(fig)

        logger.info("График (top IPs) сохранён: %s", output_path)
        return output_path


    def plot_cvss_scores(self, vulnerabilities: list, filename: str = "cvss_scores.png") -> Optional[Path]:
        """
        Строит горизонтальную столбчатую диаграмму уязвимостей
        из Vulners, упорядоченных по CVSS-баллу.

        Params:
            vulnerabilities (list[Vulnerability]): Список уязвимостей с CVSS >= cvss_threshold (задается в .env).
            filename (str): Имя выходного файла.

        Returns:
            Path | None
        """
        if not vulnerabilities:
            logger.warning("Нет данных об уязвимостях для построения графика.")
            return None

        # Сортируем по убыванию CVSS
        sorted_vulns = sorted(vulnerabilities, key=lambda v: v.cvss_score, reverse=True)

        labels = [v.vuln_id for v in sorted_vulns]
        scores = [v.cvss_score for v in sorted_vulns]

        def cvss_color(score: float) -> str:
            if score >= 9.0:
                return SEVERITY_COLORS["CRITICAL"]
            if score >= 7.0:
                return SEVERITY_COLORS["HIGH"]
            if score >= 4.0:
                return SEVERITY_COLORS["MEDIUM"]
            return SEVERITY_COLORS["LOW"]

        colors = [cvss_color(s) for s in scores]

        fig, ax = plt.subplots(figsize=(10, max(4, len(labels) * 0.8)))
        bars = ax.barh(labels, scores, color=colors, edgecolor="white", height=0.6)

        # Подписи CVSS-баллов
        for bar, score in zip(bars, scores):
            ax.text(
                bar.get_width() + 0.05,
                bar.get_y() + bar.get_height() / 2,
                f"{score:.1f}",
                va="center",
                ha="left",
                fontsize=11,
                fontweight="bold",
            )

        ax.set_xlim(0, 11)
        ax.set_xlabel("CVSS Score", fontsize=11)
        ax.set_title(
            "Уязвимости Vulners — CVSS баллы",
            fontsize=14,
            fontweight="bold",
            pad=15,
        )
        ax.axvline(x=9.0, color="#D32F2F", linestyle="--", alpha=0.6, label="Critical (≥9.0)")
        ax.axvline(x=7.0, color="#F57C00", linestyle="--", alpha=0.6, label="High (≥7.0)")
        ax.legend(fontsize=9, loc="lower right")
        ax.invert_yaxis()
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

        plt.tight_layout()
        output_path = self.output_dir / filename
        plt.savefig(output_path, dpi=150, bbox_inches="tight")
        plt.close(fig)

        logger.info("График (CVSS) сохранён: %s", output_path)
        return output_path


    def plot_threat_timeline(self, suricata_df: pd.DataFrame, filename: str = "threat_timeline.png") -> Optional[Path]:
        """
        Строит временную шкалу алертов Suricata, сгруппированных
        по уровню критичности.

        Params:
            suricata_df (pd.DataFrame): DataFrame с колонками timestamp и severity.
            filename (str): Имя выходного файла.

        Returns
            Path | None
        """
        if suricata_df.empty or "timestamp" not in suricata_df.columns:
            logger.warning("Нет данных Suricata для построения временно́й шкалы.")
            return None

        df = suricata_df.copy()
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
        df = df.dropna(subset=["timestamp"])
        df = df.sort_values("timestamp")

        fig, ax = plt.subplots(figsize=(12, 5))

        for severity, color in SEVERITY_COLORS.items():
            subset = df[df["severity"] == severity]
            if subset.empty:
                continue
            ax.scatter(
                subset["timestamp"],
                [severity] * len(subset),
                color=color,
                s=120,
                zorder=3,
                label=f"{severity} ({len(subset)})",
                edgecolors="white",
                linewidths=0.8,
            )

        ax.set_title(
            "Временная шкала алертов Suricata",
            fontsize=14,
            fontweight="bold",
            pad=15,
        )
        ax.set_xlabel("Время", fontsize=11)
        ax.set_ylabel("Уровень критичности", fontsize=11)
        ax.legend(loc="upper right", fontsize=9)
        ax.grid(axis="x", linestyle="--", alpha=0.4)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

        fig.autofmt_xdate(rotation=30, ha="right")
        plt.tight_layout()

        output_path = self.output_dir / filename
        plt.savefig(output_path, dpi=150, bbox_inches="tight")
        plt.close(fig)

        logger.info("График (timeline) сохранён: %s", output_path)
        return output_path


    def generate_all(
        self,
        summary: dict,
        threat_events: list,
        threats_df: pd.DataFrame,
        vulnerabilities: list,
        suricata_df: pd.DataFrame,
    ) -> dict[str, Optional[Path]]:
        """
        Универсальный метод, формирующий все отчёты и графики за один вызов.

        Params:
            summary (dict): Итоговая сводка по угрозам (из ThreatAnalyzer.get_summary()).
            threat_events (list[ThreatEvent]): Список событий-алертов и уязвимостей.
            threats_df (pd.DataFrame): DataFrame с угрозами (из ThreatAnalyzer.get_threats_dataframe()).
            vulnerabilities : list[Vulnerability]: Список уязвимостей с CVSS >= cvss_threshold (задается в .env).
            suricata_df (pd.DataFrame): DataFrame с колонками timestamp и severity.

        Returns
            dict[str, Path | None]: Словарь {название артефакта: путь к файлу}.
        """
        artifacts: dict[str, Optional[Path]] = {}

        artifacts["json_report"] = self.save_json_report(summary, threat_events)
        artifacts["csv_report"] = self.save_csv_report(threats_df)
        artifacts["severity_chart"] = self.plot_severity_distribution(summary)
        artifacts["top_ips_chart"] = self.plot_top_source_ips(summary)
        artifacts["cvss_chart"] = self.plot_cvss_scores(vulnerabilities)
        artifacts["timeline_chart"] = self.plot_threat_timeline(suricata_df)

        # Итоговый вывод
        print("\n📁 Сохранённые артефакты:")
        for name, path in artifacts.items():
            status = str(path) if path else "— не создан (нет данных)"
            print(f"   {name:20s}: {status}")

        return artifacts