import csv
import re
from pathlib import Path


# Пути проекта
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
CONTRACTS_DIR = DATA_DIR / "contracts_txt"
CHECKLIST_FILE = DATA_DIR / "contract_checklist.csv"
REPORTS_DIR = BASE_DIR / "reports"

ISSUES_FILE = REPORTS_DIR / "contract_issues.csv"
SUMMARY_FILE = REPORTS_DIR / "contract_summary.md"


def ensure_reports_dir():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def load_rules(csv_path: Path):
    rules = []

    if not csv_path.exists():
        raise FileNotFoundError(f"Файл с правилами не найден: {csv_path}")

    with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)

        required_columns = {"rule_id", "rule_type", "pattern", "severity", "comment"}
        if not required_columns.issubset(set(reader.fieldnames or [])):
            raise ValueError(
                "В contract_checklist.csv отсутствуют обязательные колонки: "
                "rule_id, rule_type, pattern, severity, comment"
            )

        for row in reader:
            rule_type = (row.get("rule_type") or "").strip().lower()
            if rule_type not in {"required", "risk"}:
                print(
                    f"Предупреждение: правило {row.get('rule_id')} пропущено, "
                    f"так как rule_type должен быть 'required' или 'risk'."
                )
                continue

            pattern_raw = (row.get("pattern") or "").strip()
            pattern_variants = [p.strip() for p in pattern_raw.split(";") if p.strip()]

            if not pattern_variants:
                print(
                    f"Предупреждение: правило {row.get('rule_id')} пропущено, "
                    f"так как pattern пустой."
                )
                continue

            rules.append({
                "rule_id": (row.get("rule_id") or "").strip(),
                "rule_type": rule_type,
                "pattern": pattern_raw,
                "pattern_variants": pattern_variants,
                "severity": (row.get("severity") or "").strip(),
                "comment": (row.get("comment") or "").strip(),
            })

    return rules


def load_contracts(contracts_dir: Path):
    if not contracts_dir.exists():
        raise FileNotFoundError(f"Папка с договорами не найдена: {contracts_dir}")

    return sorted(contracts_dir.glob("*.txt"))


def read_contract_text(contract_path: Path) -> str:
    encodings_to_try = [
        "utf-8",
        "utf-8-sig",
        "utf-16",
        "cp1251",
        "cp866",
        "koi8-r",
    ]

    for enc in encodings_to_try:
        try:
            return contract_path.read_text(encoding=enc)
        except UnicodeDecodeError:
            continue

    return contract_path.read_text(encoding="utf-8", errors="ignore")


def normalize_text(text: str) -> str:
    text = text.lower().replace("ё", "е")
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def count_occurrences(text: str, variants):
    total_count = 0
    first_snippet = ""

    for variant in variants:
        variant_normalized = normalize_text(variant)
        pattern = re.escape(variant_normalized)

        matches = list(re.finditer(pattern, text))
        total_count += len(matches)

        if matches and not first_snippet:
            match = matches[0]
            start = max(0, match.start() - 60)
            end = min(len(text), match.end() + 60)
            first_snippet = text[start:end].strip()

    return total_count, first_snippet


def get_status(rule_type: str, match_count: int) -> str:
    if rule_type == "required":
        return "FOUND" if match_count > 0 else "MISSING"
    if rule_type == "risk":
        return "FOUND_RISK" if match_count > 0 else "NOT_FOUND"
    return "UNKNOWN"


def analyze_contract(contract_path: Path, rules):
    raw_text = read_contract_text(contract_path)
    normalized_text = normalize_text(raw_text)
    results = []

    for rule in rules:
        match_count, snippet = count_occurrences(
            normalized_text,
            rule["pattern_variants"]
        )
        status = get_status(rule["rule_type"], match_count)

        results.append({
            "contract_file": contract_path.name,
            "rule_id": rule["rule_id"],
            "rule_type": rule["rule_type"],
            "severity": rule["severity"],
            "pattern": rule["pattern"],
            "status": status,
            "match_count": match_count,
            "snippet": snippet,
            "comment": rule["comment"],
        })

    return results


def save_issues_report(results, output_file: Path):
    fieldnames = [
        "contract_file",
        "rule_id",
        "rule_type",
        "severity",
        "pattern",
        "status",
        "match_count",
        "snippet",
        "comment",
    ]

    with output_file.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)


def severity_rank(severity: str) -> int:
    ranking = {
        "Критично": 1,
        "Важно": 2,
        "Низкий": 3,
    }
    return ranking.get(severity, 99)


def get_key_findings(contract_results, max_findings: int = 5):
    important_statuses = {"MISSING", "FOUND_RISK"}

    filtered = [
        row for row in contract_results
        if row["status"] in important_statuses
    ]

    filtered.sort(
        key=lambda x: (
            severity_rank(x["severity"]),
            0 if x["status"] == "MISSING" else 1,
            x["rule_id"]
        )
    )

    findings = []
    for row in filtered[:max_findings]:
        pattern_short = row["pattern"]
        if len(pattern_short) > 70:
            pattern_short = pattern_short[:67] + "..."

        line = (
            f"- **[{row['severity']}] {row['status']}** — "
            f"`{row['rule_id']}`: {pattern_short}. "
            f"{row['comment']}"
        )

        if row["match_count"] > 0:
            line += f" Совпадений: {row['match_count']}."

        findings.append(line)

    if not findings:
        findings.append("- Существенных замечаний по заданному чек-листу не выявлено.")

    return findings


def calculate_overall_risk(contract_results) -> str:
    critical_missing = sum(
        1 for row in contract_results
        if row["severity"] == "Критично" and row["status"] == "MISSING"
    )

    critical_risk = sum(
        1 for row in contract_results
        if row["severity"] == "Критично" and row["status"] == "FOUND_RISK"
    )

    important_issues = sum(
        1 for row in contract_results
        if row["severity"] == "Важно" and row["status"] in {"MISSING", "FOUND_RISK"}
    )

    if critical_missing >= 1 or critical_risk >= 2:
        return "Высокий"
    if critical_risk == 1 or important_issues >= 2:
        return "Средний"
    return "Низкий"


def save_summary_report(all_results, contract_files, output_file: Path):
    contracts_count = len(contract_files)

    critical_count = sum(
        1 for row in all_results
        if row["severity"] == "Критично" and row["status"] in {"MISSING", "FOUND_RISK"}
    )

    results_by_contract = {}
    for row in all_results:
        results_by_contract.setdefault(row["contract_file"], []).append(row)

    lines = []
    lines.append("# Краткое резюме проверки договоров")
    lines.append("")
    lines.append(f"- Проверено договоров: **{contracts_count}**")
    lines.append(f"- Замечаний уровня **«Критично»**: **{critical_count}**")
    lines.append("")

    for contract_name in sorted(results_by_contract.keys()):
        contract_results = results_by_contract[contract_name]
        overall_risk = calculate_overall_risk(contract_results)

        lines.append(f"## Договор: `{contract_name}`")
        lines.append("")
        lines.append(f"- Итоговый уровень риска: **{overall_risk}**")
        lines.append("")

        findings = get_key_findings(contract_results, max_findings=5)
        lines.extend(findings)
        lines.append("")

    output_file.write_text("\n".join(lines), encoding="utf-8")


def main():
    print("Запуск проверки договоров...")

    ensure_reports_dir()

    rules = load_rules(CHECKLIST_FILE)
    contract_files = load_contracts(CONTRACTS_DIR)

    if not rules:
        print("Правила не найдены. Проверьте файл contract_checklist.csv")
        return

    if not contract_files:
        print("Файлы договоров не найдены в папке data/contracts_txt/")
        return

    all_results = []

    for contract_path in contract_files:
        try:
            contract_results = analyze_contract(contract_path, rules)
            all_results.extend(contract_results)
        except Exception as e:
            print(f"Ошибка при обработке файла {contract_path.name}: {e}")

    if not all_results:
        print("Не удалось обработать ни одного договора.")
        return

    save_issues_report(all_results, ISSUES_FILE)
    save_summary_report(all_results, contract_files, SUMMARY_FILE)

    print("Проверка завершена.")
    print(f"Детальный отчёт сохранён: {ISSUES_FILE}")
    print(f"Краткое резюме сохранено: {SUMMARY_FILE}")


if __name__ == "__main__":
    main()
