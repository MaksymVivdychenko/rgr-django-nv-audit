r"""Підстановка чисел і таблиць звіту РГР із файлів results/ у LaTeX.

Генерує report/generated/:
  values.tex   — \newcommand-значення для чисел у тексті (\val{key});
  tbl_*.tex    — таблиці (tabular) із CSV.
Головний файл report/main.tex підключає їх через \input. Жодне число у звіт
не вписується вручну — усе походить із results/ (правило «спочатку файли»).

Запуск: python tools/report/build_report.py
"""
from __future__ import annotations

import csv
import os
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
RESULTS = os.path.join(ROOT, "results")
GEN = os.path.join(ROOT, "report", "generated")
os.makedirs(GEN, exist_ok=True)

VALUES: dict[str, str] = {}


def rd(*parts):
    with open(os.path.join(RESULTS, *parts), encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh, delimiter=";"))


def tex_escape(s: str) -> str:
    for a, b in [("\\", r"\textbackslash{}"), ("&", r"\&"), ("%", r"\%"),
                 ("$", r"\$"), ("#", r"\#"), ("_", r"\_"), ("{", r"\{"),
                 ("}", r"\}"), ("~", r"\textasciitilde{}"), ("^", r"\textasciicircum{}")]:
        s = s.replace(a, b)
    return s


def put(key, value):
    VALUES[key] = str(value)


def table(fname, colspec, headers, rows, caption, label, note=None, small=True):
    """Записує longtable-таблицю у generated/<fname>.tex."""
    out = [r"\begin{small}" if small else ""]
    out.append(r"\begin{longtable}{%s}" % colspec)
    out.append(r"\caption{%s}\label{%s}\\" % (caption, label))
    head = " & ".join(r"\textbf{%s}" % h for h in headers) + r" \\"
    out.append(r"\hline " + head + r" \hline")
    out.append(r"\endfirsthead")
    out.append(r"\multicolumn{%d}{l}{\footnotesize Продовження таблиці~\ref{%s}}\\" % (len(headers), label))
    out.append(r"\hline " + head + r" \hline \endhead")
    out.append(r"\hline \endfoot")
    for r in rows:
        out.append(" & ".join(str(c) for c in r) + r" \\ \hline")
    out.append(r"\end{longtable}")
    if note:
        out.append(r"\par\noindent{\footnotesize %s}" % note)
    out.append(r"\end{small}" if small else "")
    with open(os.path.join(GEN, fname + ".tex"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(out))


def num(s):
    return s.replace(".", ",")


def breakable(s):
    """Дозволяє перенос довгих токенів (імен файлів, правил) по _ . -"""
    for ch in ("\\_", ".", "-"):
        s = s.replace(ch, ch + r"\allowbreak{}")
    return s


# ------------------------------------------------------------------ модель загроз
def build_threats():
    rows = rd("threat_model", "threat_register.csv")
    put("threatsTotal", len(rows))
    put("threatsHigh", sum(1 for r in rows if r["risk_level"] == "високий"))
    sev = Counter(r["cvss_severity"] for r in rows)
    put("threatsCritical", sev.get("Critical", 0))
    put("threatsHighSev", sev.get("High", 0))
    # Оцінки CVSS за підтвердженими вразливостями — для тексту розділу 3.
    for r in rows:
        if r["vuln"].startswith("V-"):
            put("cvss" + r["vuln"].replace("-", ""), num(r["cvss_score"]))
    # реєстр ризиків
    trows = [[r["id"], tex_escape(r["element"]), r["stride"], tex_escape(r["threat"][:70]),
              num(r["cvss_score"]), r["cvss_severity"], r["risk_rank"], r["risk_level"]]
             for r in rows]
    table("tbl_threats", r"|l|L{3.0cm}|c|L{4.6cm}|c|c|c|l|",
          ["№", "Елемент", "STRIDE", "Загроза", "CVSS", "Рівень", "Ранг", "Ризик"],
          trows, "Реєстр ризиків за моделлю STRIDE та CVSS 3.1", "tab:threats",
          note="STRIDE: S — підміна, T — підробка, R — заперечення, I — розкриття, "
               "D — відмова, E — підвищення привілеїв.")
    # зведення STRIDE
    sc = rd("threat_model", "stride_counts.csv")
    names = {"S": "Spoofing (підміна)", "T": "Tampering (підробка)",
             "R": "Repudiation (заперечення)", "I": "Information disclosure (розкриття)",
             "D": "Denial of service (відмова)", "E": "Elevation of privilege (привілеї)"}
    table("tbl_stride", r"|l|l|c|", ["STRIDE", "Категорія", "Кількість"],
          [[r["stride"], names.get(r["stride"], ""), r["count"]] for r in sc],
          "Розподіл загроз за категоріями STRIDE", "tab:stride", small=False)


# ------------------------------------------------------------------ сканування
def build_scan():
    bs = {r["tool"]: r for r in rd("before", "scan_summary.csv")}
    put("sastBefore", sum(int(bs[t]["total"]) for t in ("Bandit", "Semgrep", "gitleaks")))
    put("sastTPbefore", sum(int(bs[t]["TP"]) for t in ("Bandit", "Semgrep", "gitleaks")))
    put("scaTotal", bs["pip-audit"]["total"])
    put("scaTP", bs["pip-audit"]["TP"])
    table("tbl_scan_summary", r"|l|c|c|c|",
          ["Інструмент", "Знахідок", "Істинних (TP)", "Хибнопозит. (FP)"],
          [[r["tool"], r["total"], r["TP"], r["FP"]] for r in rd("before", "scan_summary.csv")],
          "Зведення знахідок інструментів (базова лінія) з результатами тріажу",
          "tab:scansum", small=False)
    # повний тріаж SAST
    srows = []
    for r in rd("before", "sast_findings.csv"):
        srows.append([r["id"], r["tool"], breakable(tex_escape(r["rule"][:26])),
                      breakable(tex_escape(os.path.basename(r["file"]))), r["line"], r["cwe"],
                      r["verdict"], tex_escape(r["link"])])
    table("tbl_sast", r"|l|l|L{2.3cm}|L{3.0cm}|c|L{1.6cm}|c|c|",
          ["ID", "Інстр.", "Правило", "Файл", "Рядок", "CWE", "Вердикт", "Звʼязок"],
          srows, "Тріаж знахідок статичного аналізу (SAST)", "tab:sast",
          note="Вердикт: TP — істинна; FP — хибнопозитивна. Звʼязок — вразливість (V) "
               "або пункт плану усунення (R).")
    # SCA — лише застосовні
    carows = [[tex_escape(r["package"]), r["version"], tex_escape(r["cve"]),
               r["fix_versions"].split(",")[0], r["verdict"]]
              for r in rd("before", "sca_findings.csv") if r["verdict"] == "TP"]
    table("tbl_sca", r"|l|c|l|c|c|", ["Пакет", "Версія", "CVE", "Випр. у", "Вердикт"],
          carows, "Застосовні вразливості залежностей (SCA, pip-audit)", "tab:sca", small=False)


# ------------------------------------------------------------------ PoC / до-після
def build_poc():
    rows = rd("before", "poc", "poc_summary.csv")
    put("pocTotal", len(rows))
    put("pocExploited", sum(1 for r in rows if r["exploited"] == "yes"))
    prows = [[r["vuln"], tex_escape(r["title"]), tex_escape(r["evidence"][:72])] for r in rows]
    table("tbl_poc", r"|l|L{5.0cm}|L{6.4cm}|", ["ID", "Вразливість", "Спостережний доказ"],
          prows, "Підтверджені вразливості та докази експлуатованості", "tab:poc")
    cmp = rd("compare", "poc_before_after.csv")
    crows = [[r["vuln"], tex_escape(r["title"][:52]),
              "так" if r["exploited_before"] == "yes" else "ні",
              "так" if r["exploited_after"] == "yes" else "ні"] for r in cmp]
    table("tbl_poc_ba", r"|l|L{7.2cm}|c|c|",
          ["ID", "Вразливість", "Експл. до", "Експл. після"], crows,
          "Повторне підтвердження вразливостей до та після виправлень", "tab:pocba", small=False)


def build_compare():
    cmp = rd("compare", "scan_before_after.csv")
    crows = [[r["tool"], r["total_before"], r["TP_before"], r["total_after"],
              r["TP_after"], num(r["delta_TP"])] for r in cmp]
    table("tbl_scan_ba", r"|l|c|c|c|c|c|",
          ["Інструмент", "Усього до", "TP до", "Усього після", "TP після", "Δ TP"],
          crows, "Знахідки інструментів до та після виправлень", "tab:scanba", small=False)
    semg = next(r for r in cmp if r["tool"] == "Semgrep")
    put("semgrepTPbefore", semg["TP_before"])
    put("semgrepTPafter", semg["TP_after"])


def build_tests():
    bt = {r["status"]: int(r["count"]) for r in rd("before", "tests", "tests_totals.csv")}
    at = {r["status"]: int(r["count"]) for r in rd("after", "tests", "tests_totals.csv")}
    total = sum(at.values())
    put("testsTotal", total)
    put("testsFailBefore", bt.get("FAIL", 0) + bt.get("ERROR", 0))
    put("testsOkAfter", at.get("ok", 0))
    rows = rd("compare", "tests_before_after.csv")
    trows = [[tex_escape(r["test"].replace("test_", "")), r["before"], r["after"]] for r in rows]
    table("tbl_tests", r"|L{9.0cm}|c|c|", ["Тест", "До", "Після"], trows,
          "Результати регресійних тестів до та після виправлень", "tab:tests")


def write_values():
    lines = [r"%% Згенеровано build_report.py — не редагувати вручну.",
             r"\makeatletter",
             r"\def\val#1{\csname rgr@#1\endcsname}"]
    for k, v in VALUES.items():
        lines.append(r"\expandafter\def\csname rgr@%s\endcsname{%s}" % (k, v))
    lines.append(r"\makeatother")
    with open(os.path.join(GEN, "values.tex"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main():
    build_threats()
    build_scan()
    build_poc()
    build_compare()
    build_tests()
    write_values()
    print("Згенеровано у report/generated/:")
    for f in sorted(os.listdir(GEN)):
        print("  ", f)
    print("Значень:", len(VALUES))
    for k in sorted(VALUES):
        print("   \\val{%s} = %s" % (k, VALUES[k]))


if __name__ == "__main__":
    main()
