"""Генератор усіх результатів РГР (варіант 6, django.nV, контроль доступу).

Одна команда з кореня репозиторію:
    python audit/run_all.py all --phase before     # базова лінія (вразлива версія)
    python audit/run_all.py all --phase after      # після виправлень
    python audit/run_all.py compare                # таблиці «до/після»
Окремі етапи: threats | scan | poc | tests  (з --phase).

Усе зберігається в results/: сирі звіти інструментів (raw/), зведені CSV,
протоколи PoC (запит/відповідь), вивід регресійних тестів. CSV — UTF-8 з BOM,
розділювач «;», десяткова кома (для українського Excel).
Ручні рішення (тріаж, загрози, вектори CVSS) — вхідні дані в audit/data/*.csv.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import math
import os
import subprocess
import sys
from collections import Counter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATA = os.path.join(ROOT, "audit", "data")
RESULTS = os.path.join(ROOT, "results")
COMPOSE = ["docker", "compose", "-f", os.path.join(ROOT, "stand", "docker-compose.yml")]
TOOLS_IMAGE = "rgr-v6-tools"
GITLEAKS_IMAGE = "zricethezav/gitleaks:v8.21.2"
SEMGREP_CONFIGS = ["p/python", "p/django"]  # лише готові набори правил

# Дві версії застосунку — окремі каталоги, без «бігання по комітах»:
APP_FOR_PHASE = {"before": "app_vulnerable", "after": "app_fixed"}
APP_DIRS = set(APP_FOR_PHASE.values())


def norm_path(p):
    """Прибирає префікс каталогу версії, щоб шлях був однаковий для обох версій
    (напр. 'app_vulnerable/taskManager/views.py' -> 'taskManager/views.py').
    Так тріаж і порівняння «до/після» зіставляються незалежно від версії."""
    p = p.replace("\\", "/")
    head, _, tail = p.partition("/")
    return tail if head in APP_DIRS and tail else p


# ------------------------------------------------------------------ CSV

def fmt(v):
    if isinstance(v, float):
        return f"{v:.1f}".replace(".", ",")
    return v


def write_csv(path, header, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(header)
        for r in rows:
            w.writerow([fmt(x) for x in r])
    print(f"  -> {os.path.relpath(path, ROOT)} ({len(rows)} рядків)")


def read_csv(path):
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh, delimiter=";"))


def run(cmd, **kw):
    print("  $", " ".join(cmd))
    return subprocess.run(cmd, **kw)


def host_path(p):
    return p.replace("\\", "/")


# ------------------------------------------------------------------ CVSS 3.1
# Формули специфікації FIRST CVSS v3.1 (як у lab01_threat_model/cvss.py курсу).
AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def roundup(x):
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss_base(vector):
    m = dict(p.split(":") for p in vector.replace("CVSS:3.1/", "").split("/"))
    changed = m["S"] == "C"
    pr = (PR_C if changed else PR_U)[m["PR"]]
    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploit = 8.22 * AV[m["AV"]] * AC[m["AC"]] * pr * UI[m["UI"]]
    if impact <= 0:
        return 0.0, impact, exploit
    raw = min((1.08 if changed else 1.0) * (impact + exploit), 10)
    return roundup(raw), impact, exploit


def severity(score):
    if score == 0:
        return "None"
    return "Low" if score < 4 else "Medium" if score < 7 else "High" if score < 9 else "Critical"


# ------------------------------------------------------------------ модель загроз

LIKELIHOOD = {"висока": 3, "середня": 2, "низька": 1}


def threats():
    """Реєстр ризиків: CVSS-оцінка кожної загрози + ранг = імовірність × вплив."""
    out = os.path.join(RESULTS, "threat_model")
    rows = []
    for t in read_csv(os.path.join(DATA, "threats.csv")):
        if t.get(None) or not str(t["cvss"]).startswith("CVSS"):
            raise SystemExit(f"threats.csv: зсув колонок у рядку {t['id']} "
                             f"(зайва ';' у полі?) — cvss='{t['cvss']}'")
        score, imp, expl = cvss_base(t["cvss"])
        impact_lvl = 3 if score >= 7 else 2 if score >= 4 else 1
        rank = LIKELIHOOD[t["likelihood"]] * impact_lvl
        rows.append([t["id"], t["element"], t["stride"], t["threat"], t["property"], t["cvss"],
                     score, severity(score), round(imp, 2), round(expl, 2), t["likelihood"],
                     impact_lvl, rank, "високий" if rank >= 6 else "середній" if rank >= 3 else "низький",
                     t["decision"], t["countermeasure"], t["vuln"]])
    write_csv(os.path.join(out, "threat_register.csv"),
              ["id", "element", "stride", "threat", "property", "cvss_vector", "cvss_score",
               "cvss_severity", "impact_subscore", "exploitability_subscore", "likelihood",
               "impact_level", "risk_rank", "risk_level", "decision", "countermeasure", "vuln"], rows)
    by = Counter(r[2] for r in rows)
    write_csv(os.path.join(out, "stride_counts.csv"), ["stride", "count"], sorted(by.items()))
    return rows


# ------------------------------------------------------------------ сканування

def source_line(path, line):
    try:
        with open(os.path.join(ROOT, path), encoding="utf-8", errors="replace") as fh:
            return fh.read().splitlines()[line - 1].strip()
    except (OSError, IndexError):
        return ""


def scan(phase):
    raw = os.path.join(RESULTS, phase, "raw")
    os.makedirs(raw, exist_ok=True)
    work, out = host_path(ROOT), host_path(raw)
    app = APP_FOR_PHASE[phase]  # каталог версії застосунку для цієї фази
    sg = " ".join(f"--config {c}" for c in SEMGREP_CONFIGS)
    script = (
        "bandit --version | head -1 > /out/versions.txt; semgrep --version >> /out/versions.txt; "
        "pip-audit --version >> /out/versions.txt; "
        f"bandit -q -r {app} -f json -o /out/bandit.json; "
        f"semgrep --metrics=off {sg} --json --output /out/semgrep.json {app} 2>/out/semgrep.log; "
        f"pip-audit -r {app}/requirements.txt -f json -o /out/pip-audit.json 2>/out/pip-audit.log; "
        f"cyclonedx-py requirements {app}/requirements.txt -o /out/sbom.cdx.json; true")
    env = dict(os.environ, MSYS_NO_PATHCONV="1")
    run(["docker", "run", "--rm", "-v", f"{work}:/work:ro", "-v", f"{out}:/out", TOOLS_IMAGE,
         "sh", "-c", script], check=True, env=env)
    run(["docker", "run", "--rm", "-v", f"{work}:/work:ro", "-v", f"{out}:/out", GITLEAKS_IMAGE,
         "dir", f"/work/{app}", "--report-format", "json", "--report-path", "/out/gitleaks.json",
         "--exit-code", "0"], check=True, env=env, capture_output=True)
    with open(os.path.join(raw, "scan_info.json"), "w", encoding="utf-8") as fh:
        json.dump({"date": dt.date.today().isoformat(), "semgrep_configs": SEMGREP_CONFIGS,
                   "gitleaks": GITLEAKS_IMAGE}, fh, ensure_ascii=False, indent=1)
    findings(phase)


def findings(phase):
    """Зводить сирі звіти в одну таблицю й застосовує рішення тріажу."""
    raw = os.path.join(RESULTS, phase, "raw")
    rows = []  # tool, rule, severity, file, line, code, cwe, message
    for r in json.load(open(os.path.join(raw, "bandit.json"), encoding="utf-8"))["results"]:
        fn = r["filename"]
        rows.append(["Bandit", r["test_id"], r["issue_severity"], norm_path(fn), r["line_number"],
                     source_line(fn, r["line_number"]), f"CWE-{r['issue_cwe']['id']}",
                     r["issue_text"]])
    for r in json.load(open(os.path.join(raw, "semgrep.json"), encoding="utf-8"))["results"]:
        cwe = r["extra"].get("metadata", {}).get("cwe", [""])
        cwe = (cwe[0] if isinstance(cwe, list) else cwe).split(":")[0]
        rows.append(["Semgrep", r["check_id"].split(".")[-1], r["extra"]["severity"], norm_path(r["path"]),
                     r["start"]["line"], source_line(r["path"], r["start"]["line"]), cwe,
                     r["extra"]["message"].split("\n")[0][:200]])
    for r in json.load(open(os.path.join(raw, "gitleaks.json"), encoding="utf-8")) or []:
        rows.append(["gitleaks", r["RuleID"], "HIGH", norm_path(r["File"]), r["StartLine"], "", "CWE-798",
                     r["Description"]])
    sca = []
    for d in json.load(open(os.path.join(raw, "pip-audit.json"), encoding="utf-8"))["dependencies"]:
        for v in d.get("vulns", []):
            cve = next((a for a in v["aliases"] if a.startswith("CVE-")), v["id"])
            sca.append([d["name"], d["version"], v["id"], cve, ", ".join(v["fix_versions"]),
                        v["description"].replace("\n", " ")[:220]])

    # тріаж SAST: ключ — інструмент, правило, файл і текст рядка (стійкий до зсуву рядків)
    tri = {(t["tool"], t["rule"], t["file"], t["code"]): t for t in read_csv(os.path.join(DATA, "triage_sast.csv"))}
    out, untriaged = [], 0
    for i, r in enumerate(sorted(rows, key=lambda x: (x[0], x[3], x[4])), 1):
        t = tri.get((r[0], r[1], r[3], r[5]))
        if t is None:
            untriaged += 1
        out.append([f"S{i:02d}"] + r + ([t["verdict"], t["link"], t["rationale"]] if t else ["?", "", ""]))
    write_csv(os.path.join(RESULTS, phase, "sast_findings.csv"),
              ["id", "tool", "rule", "severity", "file", "line", "code", "cwe", "message",
               "verdict", "link", "rationale"], out)

    tri_sca = {t["id"]: t for t in read_csv(os.path.join(DATA, "triage_sca.csv"))}
    sca_out = []
    for r in sorted(sca, key=lambda x: x[2]):
        t = tri_sca.get(r[2])
        if t is None:
            untriaged += 1
        sca_out.append(r + ([t["verdict"], t["rationale"]] if t else ["?", ""]))
    write_csv(os.path.join(RESULTS, phase, "sca_findings.csv"),
              ["package", "version", "id", "cve", "fix_versions", "description", "verdict", "rationale"],
              sca_out)

    summ = Counter()
    for r in out:
        summ[(r[1], r[9])] += 1
    for r in sca_out:
        summ[("pip-audit", r[6])] += 1
    tools = ["Bandit", "Semgrep", "gitleaks", "pip-audit"]
    write_csv(os.path.join(RESULTS, phase, "scan_summary.csv"),
              ["tool", "total", "TP", "FP", "untriaged"],
              [[t, sum(v for (k, _), v in summ.items() if k == t), summ[(t, "TP")], summ[(t, "FP")],
                summ[(t, "?")]] for t in tools])
    if untriaged:
        print(f"  !! {untriaged} знахідок без рішення тріажу (verdict='?') — доповніть audit/data/triage_*.csv")


# ------------------------------------------------------------------ PoC і тести

def poc(phase):
    # APP_SRC задає, яку версію застосунку збере стенд (build arg у Dockerfile.app).
    env = dict(os.environ, APP_SRC=APP_FOR_PHASE[phase])
    run(COMPOSE + ["up", "-d", "--build", "--force-recreate", "--wait", "app"], check=True, env=env)
    run(COMPOSE + ["--profile", "poc", "run", "--rm", "attacker", "python", "/audit/poc.py",
                   "--phase", phase], check=True, env=env)


def tests(phase):
    out = os.path.join(RESULTS, phase, "tests")
    os.makedirs(out, exist_ok=True)
    env = dict(os.environ, APP_SRC=APP_FOR_PHASE[phase])  # версія застосунку для цієї фази
    run(COMPOSE + ["build", "app"], check=True, env=env)
    p = run(COMPOSE + ["run", "--rm", "--no-deps", "--entrypoint", "", "-e",
                       "PYTHONWARNINGS=ignore", "app", "python", "manage.py",
                       "test", "taskManager", "-v", "2"], capture_output=True, text=True,
            encoding="utf-8", errors="replace", env=env)
    log = p.stdout + p.stderr
    with open(os.path.join(out, "test_output.txt"), "w", encoding="utf-8") as fh:
        fh.write(log)
    parse_tests(log, out)


def parse_tests(log, out):
    """Розбирає вивід `manage.py test -v 2` у CSV, стійко до вкладених попереджень."""
    import re as _re
    rows = []
    # Django -v2: "test_name (taskManager.tests.Class) ... <status>"
    pat = _re.compile(r"^(test\w+)\s+\(([\w.]+)\)\s+\.\.\.\s+(ok|FAIL|ERROR|skipped|"
                      r"expected failure|unexpected success)", _re.MULTILINE)
    for m in pat.finditer(log):
        rows.append([m.group(1), m.group(2), m.group(3)])
    write_csv(os.path.join(out, "tests_summary.csv"), ["test", "class", "status"], rows)
    st = Counter(r[2] for r in rows)
    write_csv(os.path.join(out, "tests_totals.csv"), ["status", "count"], sorted(st.items()))


# ------------------------------------------------------------------ до/після

def compare():
    out = os.path.join(RESULTS, "compare")
    b = {r["tool"]: r for r in read_csv(os.path.join(RESULTS, "before", "scan_summary.csv"))}
    a = {r["tool"]: r for r in read_csv(os.path.join(RESULTS, "after", "scan_summary.csv"))}
    write_csv(os.path.join(out, "scan_before_after.csv"),
              ["tool", "total_before", "TP_before", "total_after", "TP_after", "delta_TP"],
              [[t, b[t]["total"], b[t]["TP"], a[t]["total"], a[t]["TP"], int(a[t]["TP"]) - int(b[t]["TP"])]
               for t in b])

    def keyed(phase):
        return Counter((r["tool"], r["rule"], r["file"]) for r in
                       read_csv(os.path.join(RESULTS, phase, "sast_findings.csv")))
    kb, ka = keyed("before"), keyed("after")
    write_csv(os.path.join(out, "sast_rules_before_after.csv"), ["tool", "rule", "file", "before", "after"],
              [[*k, kb[k], ka[k]] for k in sorted(set(kb) | set(ka))])

    pb = {r["vuln"]: r for r in read_csv(os.path.join(RESULTS, "before", "poc", "poc_summary.csv"))}
    pa = {r["vuln"]: r for r in read_csv(os.path.join(RESULTS, "after", "poc", "poc_summary.csv"))}
    write_csv(os.path.join(out, "poc_before_after.csv"), ["vuln", "title", "exploited_before", "exploited_after"],
              [[v, pb[v]["title"], pb[v]["exploited"], pa[v]["exploited"]] for v in pb])

    tb = {r["test"]: r["status"] for r in read_csv(os.path.join(RESULTS, "before", "tests", "tests_summary.csv"))}
    ta = {r["test"]: r["status"] for r in read_csv(os.path.join(RESULTS, "after", "tests", "tests_summary.csv"))}
    write_csv(os.path.join(out, "tests_before_after.csv"), ["test", "before", "after"],
              [[t, tb.get(t, "—"), ta.get(t, "—")] for t in sorted(set(tb) | set(ta))])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=["all", "threats", "scan", "findings", "poc", "tests", "compare"])
    ap.add_argument("--phase", choices=["before", "after"])
    a = ap.parse_args()
    if a.stage in ("scan", "findings", "poc", "tests", "all") and not a.phase:
        ap.error("потрібно --phase")
    print(f"== {a.stage} {a.phase or ''}")
    if a.stage in ("threats", "all"):
        threats()
    if a.stage in ("scan", "all"):
        scan(a.phase)
    if a.stage == "findings":
        findings(a.phase)
    if a.stage in ("poc", "all"):
        poc(a.phase)
    if a.stage in ("tests", "all"):
        tests(a.phase)
    if a.stage == "compare":
        compare()


if __name__ == "__main__":
    sys.exit(main())
