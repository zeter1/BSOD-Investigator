"""Контроль структуры новых записей; исторические форматы сохраняются."""
import argparse
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARK = "<!-- changelog-entry:v1 -->"
CYR = re.compile(r"[А-Яа-яЁё]")
HEAD = re.compile(r"^(#{2,6}) (.+)$", re.M)
FIELDS = ("Причина", "Изменение и польза", "Подробности", "Проверки")

def validate(text, previous=None):
    errors = []
    if len(CYR.findall(text)) < 100:
        errors.append("Журнал должен содержать русскоязычные пояснения.")
    for m in re.finditer(re.escape(MARK), text):
        block = re.split(r"(?m)^#{1,6} |" + re.escape(MARK), text[m.end():], maxsplit=1)[0]
        for field in FIELDS:
            hit = re.search(r"(?m)^\*\*" + re.escape(field) + r":\*\*\s*(.+)", block)
            if not hit or len(CYR.findall(hit.group(1))) < 5:
                errors.append(f"Пустое или слишком краткое поле: {field}")
    if previous is not None and "<!-- changelog-contract:v1 -->" in previous:
        old = {m.group(2) for m in HEAD.finditer(previous)}
        headings = list(HEAD.finditer(text))
        for i, m in enumerate(headings):
            title = m.group(2)
            if title in old or not re.search(r"^(?:\[?v?\d+\.\d+|\d{4}-\d{2}-\d{2}|v\d+\b)", title):
                continue
            end = next((h.start() for h in headings[i+1:] if len(h.group(1)) <= len(m.group(1))), len(text))
            if MARK not in text[m.end():end]:
                errors.append(f"Новый заголовок без структурированной записи: {title}")
    return errors

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base")
    args = parser.parse_args()
    file = ROOT / "CHANGELOG.md"
    if not file.is_file():
        raise SystemExit("Отсутствует CHANGELOG.md")
    others = [p.name for p in ROOT.iterdir() if p.is_file() and p.name.upper().startswith("CHANGELOG") and p.name != file.name]
    previous = None
    if args.base:
        result = subprocess.run(["git", "show", f"{args.base}:CHANGELOG.md"], cwd=ROOT, capture_output=True, encoding="utf-8", errors="replace")
        if result.returncode:
            raise SystemExit("Не удалось прочитать базовую историю")
        previous = result.stdout
    errors = validate(file.read_text(encoding="utf-8-sig"), previous)
    if others:
        errors.append("Дополнительные журналы: " + ", ".join(others))
    if errors:
        print("\n".join(errors))
        return 1
    print("CHANGELOG: структурная проверка пройдена.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
