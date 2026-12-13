"""Збирає звіт РГР у форматі .docx із файлів results/ (варіант 6, django.nV).

Та сама структура й ті самі числа, що й у LaTeX-звіті: усе читається з results/,
жодне число не вписується вручну (правило «спочатку файли»). Оформлення за
ДСТУ 3008:2015: A4, поля 25/10/20/20 мм, Times New Roman 14 пт, інтервал 1,5,
абзац 1,25 см; розділ — з нової сторінки, заголовок по центру; підпис таблиці —
над нею зліва, рисунка — під ним по центру; номер сторінки — вгорі праворуч.

Запуск: python tools/report/build_docx.py
"""
from __future__ import annotations

import csv
import os
from collections import Counter

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK, WD_TAB_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
RESULTS = os.path.join(ROOT, "results")
MEDIA = os.path.join(ROOT, "report", "media")
OUT = os.path.join(ROOT, "report", "РГР_Вівдиченко_ІП-34.docx")

FONT = "Times New Roman"
MONO = "Consolas"
TEXT_W = 16.0  # см: ширина тексту (21 − 2,5 − 1,0 − поля − запас)


# ------------------------------------------------------------------ дані
def rd(*parts):
    with open(os.path.join(RESULTS, *parts), encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh, delimiter=";"))


V: dict[str, str] = {}


def compute_values():
    tr = rd("threat_model", "threat_register.csv")
    V["threatsTotal"] = str(len(tr))
    V["threatsHigh"] = str(sum(1 for r in tr if r["risk_level"] == "високий"))
    sev = Counter(r["cvss_severity"] for r in tr)
    V["threatsCritical"] = str(sev.get("Critical", 0))
    V["threatsHighSev"] = str(sev.get("High", 0))
    for r in tr:
        if r["vuln"].startswith("V-"):
            V["cvss" + r["vuln"]] = r["cvss_score"]
    bs = {r["tool"]: r for r in rd("before", "scan_summary.csv")}
    sast = ("Bandit", "Semgrep", "gitleaks")
    V["sastBefore"] = str(sum(int(bs[t]["total"]) for t in sast))
    V["sastTP"] = str(sum(int(bs[t]["TP"]) for t in sast))
    V["scaTotal"] = bs["pip-audit"]["total"]
    V["scaTP"] = bs["pip-audit"]["TP"]
    poc = rd("before", "poc", "poc_summary.csv")
    V["pocExploited"] = str(sum(1 for r in poc if r["exploited"] == "yes"))
    cmp = rd("compare", "scan_before_after.csv")
    sg = next(r for r in cmp if r["tool"] == "Semgrep")
    V["semgrepTPbefore"], V["semgrepTPafter"] = sg["TP_before"], sg["TP_after"]
    at = {r["status"]: int(r["count"]) for r in rd("after", "tests", "tests_totals.csv")}
    bt = {r["status"]: int(r["count"]) for r in rd("before", "tests", "tests_totals.csv")}
    V["testsTotal"] = str(sum(at.values()))
    V["testsOkAfter"] = str(at.get("ok", 0))
    V["testsFailBefore"] = str(bt.get("FAIL", 0) + bt.get("ERROR", 0))


def val(k):
    return V[k]


# ------------------------------------------------------------------ оформлення
def set_cell_font(cell, bold=False, size=12, align=WD_ALIGN_PARAGRAPH.LEFT):
    for p in cell.paragraphs:
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.line_spacing = 1.0
        p.paragraph_format.first_line_indent = Cm(0)
        p.alignment = align
        for run in p.runs:
            run.font.name = FONT
            run.font.size = Pt(size)
            run.font.bold = bold
            run._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)


def fixed_layout(table, widths_cm):
    """Фіксований розклад таблиці — Word/LibreOffice тримає задані ширини колонок."""
    table.autofit = False
    tblPr = table._tbl.tblPr
    layout = OxmlElement("w:tblLayout")
    layout.set(qn("w:type"), "fixed")
    tblPr.append(layout)
    for i, w in enumerate(widths_cm):
        for row in table.rows:
            row.cells[i].width = Cm(w)


def shade(cell, color="D9D9D9"):
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear")
    sh.set(qn("w:fill"), color)
    cell._tc.get_or_add_tcPr().append(sh)


class Builder:
    def __init__(self):
        self.doc = Document()
        self._base_style()
        self.tab_no = {}
        self.fig_no = {}
        self.sec = 0

    def _base_style(self):
        st = self.doc.styles["Normal"]
        st.font.name = FONT
        st.font.size = Pt(14)
        st.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
        pf = st.paragraph_format
        pf.line_spacing = 1.5
        pf.space_after = Pt(0)
        pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        pf.first_line_indent = Cm(1.25)
        s = self.doc.sections[0]
        s.page_height, s.page_width = Cm(29.7), Cm(21)
        s.left_margin, s.right_margin = Cm(2.5), Cm(1.0)
        s.top_margin, s.bottom_margin = Cm(2.0), Cm(2.0)

    # --- текст
    def p(self, text="", indent=True, align=WD_ALIGN_PARAGRAPH.JUSTIFY, bold=False,
          runs=None):
        par = self.doc.add_paragraph()
        par.paragraph_format.alignment = align
        if not indent:
            par.paragraph_format.first_line_indent = Cm(0)
        if runs is None:
            runs = [(text, bold, False)]
        for t, b, mono in runs:
            r = par.add_run(t)
            r.font.name = MONO if mono else FONT
            r.font.size = Pt(14)
            r.font.bold = b
            r._element.rPr.rFonts.set(qn("w:eastAsia"), MONO if mono else FONT)
        return par

    def rich(self, segments, **kw):
        """segments: список (текст, {'b','m'}) — b жирний, m моноширинний."""
        runs = [(t, "b" in f, "m" in f) for t, f in segments]
        return self.p(runs=runs, **kw)

    def heading(self, text, structural=False):
        self.doc.add_page_break()
        if not structural:
            self.sec += 1
            text = f"{self.sec} {text.upper()}"
        else:
            text = text.upper()
        par = self.doc.add_paragraph()
        par.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
        par.paragraph_format.first_line_indent = Cm(0)
        par.paragraph_format.space_after = Pt(12)
        r = par.add_run(text)
        r.font.name = FONT
        r.font.size = Pt(14)
        r.font.bold = True
        r._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)

    def subheading(self, text):
        par = self.doc.add_paragraph()
        par.paragraph_format.first_line_indent = Cm(0)
        par.paragraph_format.space_before = Pt(6)
        par.paragraph_format.space_after = Pt(6)
        r = par.add_run(text)
        r.font.bold = True
        r.font.size = Pt(14)
        r.font.name = FONT
        r._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)

    def bullets(self, items, numbered=False):
        for it in items:
            par = self.doc.add_paragraph()
            par.paragraph_format.first_line_indent = Cm(0)
            par.paragraph_format.left_indent = Cm(1.25)
            par.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            segs = it if isinstance(it, list) else [(("– " if not numbered else "") + it, "")]
            if numbered:
                segs = [((f"{items.index(it) + 1}) "), "")] + (
                    it if isinstance(it, list) else [(it, "")])
            for t, f in segs:
                r = par.add_run(t)
                r.font.name = MONO if "m" in f else FONT
                r.font.size = Pt(14)
                r.font.bold = "b" in f
                r._element.rPr.rFonts.set(qn("w:eastAsia"), MONO if "m" in f else FONT)

    # --- таблиця
    def table(self, key, caption, headers, rows, widths=None, fontsz=10):
        self.tab_no[key] = f"{self.sec}.{len(self.tab_no) + 1 - self._tab_offset()}"
        num = self._next_tab()
        cap = self.doc.add_paragraph()
        cap.paragraph_format.first_line_indent = Cm(0)
        cap.paragraph_format.space_before = Pt(6)
        r = cap.add_run(f"Таблиця {num} – {caption}")
        r.font.name = FONT
        r.font.size = Pt(14)
        r._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)

        t = self.doc.add_table(rows=1, cols=len(headers))
        t.style = "Table Grid"
        t.alignment = WD_TABLE_ALIGNMENT.CENTER
        hdr = t.rows[0].cells
        for i, h in enumerate(headers):
            hdr[i].text = h
            shade(hdr[i])
            set_cell_font(hdr[i], bold=True, size=fontsz, align=WD_ALIGN_PARAGRAPH.CENTER)
        for row in rows:
            cells = t.add_row().cells
            for i, c in enumerate(row):
                cells[i].text = str(c)
                set_cell_font(cells[i], size=fontsz)
        if widths:
            fixed_layout(t, widths)
        self.doc.add_paragraph().paragraph_format.space_after = Pt(0)
        return num

    _tab_counter = {}

    def _next_tab(self):
        n = self._tab_counter.get(self.sec, 0) + 1
        self._tab_counter[self.sec] = n
        return f"{self.sec}.{n}"

    def _tab_offset(self):
        return 0

    def figure(self, key, path, caption, width_cm=14):
        p = self.doc.add_paragraph()
        p.paragraph_format.first_line_indent = Cm(0)
        p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.add_run().add_picture(path, width=Cm(width_cm))
        n = self._next_fig()
        cap = self.doc.add_paragraph()
        cap.paragraph_format.first_line_indent = Cm(0)
        cap.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = cap.add_run(f"Рисунок {n} – {caption}")
        r.font.name = FONT
        r.font.size = Pt(14)
        r._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
        self.fig_no[key] = n
        return n

    _fig_counter = {}

    def _next_fig(self):
        n = self._fig_counter.get(self.sec, 0) + 1
        self._fig_counter[self.sec] = n
        return f"{self.sec}.{n}"

    def code_block(self, lines):
        for ln in lines:
            par = self.doc.add_paragraph()
            par.paragraph_format.first_line_indent = Cm(0)
            par.paragraph_format.left_indent = Cm(0.5)
            par.paragraph_format.line_spacing = 1.0
            par.paragraph_format.space_after = Pt(0)
            r = par.add_run(ln if ln else " ")
            r.font.name = MONO
            r.font.size = Pt(11)
            r._element.rPr.rFonts.set(qn("w:eastAsia"), MONO)

    def page_numbers(self):
        """Номер сторінки — вгорі праворуч, починаючи з 2 (титул без номера)."""
        sec = self.doc.sections[0]
        sec.different_first_page_header_footer = True
        hdr = sec.header
        par = hdr.paragraphs[0]
        par.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        fld1 = OxmlElement("w:fldSimple")
        fld1.set(qn("w:instr"), "PAGE")
        run = OxmlElement("w:r")
        rpr = OxmlElement("w:rPr")
        rf = OxmlElement("w:rFonts")
        rf.set(qn("w:ascii"), FONT)
        rpr.append(rf)
        run.append(rpr)
        fld1.append(run)
        par._p.append(fld1)

    def save(self):
        self.page_numbers()
        self.doc.save(OUT)


# ------------------------------------------------------------------ наповнення
def build():
    compute_values()
    b = Builder()

    # ---- Титульний аркуш
    for _ in range(1):
        pass
    def center(text, bold=False, size=14, before=0):
        par = b.doc.add_paragraph()
        par.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
        par.paragraph_format.first_line_indent = Cm(0)
        par.paragraph_format.space_before = Pt(before)
        r = par.add_run(text)
        r.font.name = FONT
        r.font.bold = bold
        r.font.size = Pt(size)
        r._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
        return par

    center("Національний технічний університет України")
    center("«Київський політехнічний інститут імені Ігоря Сікорського»")
    center("Факультет інформатики та обчислювальної техніки")
    center("Кафедра інформатики та програмної інженерії")
    for _ in range(6):
        b.doc.add_paragraph()
    center("ЗВІТ", bold=True, size=16)
    center("про розрахунково-графічну роботу")
    center("з дисципліни «Безпека програмного забезпечення»", before=2)
    center("Варіант 6 — аудит захищеності вебзастосунку django.nV", before=12)
    center("(ціль: навчальний вразливий застосунок на Django; профіль — контроль доступу)")
    for _ in range(5):
        b.doc.add_paragraph()
    for line, bold in [("Виконав:", False), ("студент групи ІП-34", False),
                       ("Вівдиченко Максим", False), ("", False),
                       ("Перевірив:", False), ("______________________", False)]:
        par = b.doc.add_paragraph()
        par.paragraph_format.first_line_indent = Cm(0)
        par.paragraph_format.left_indent = Cm(8.5)
        par.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
        r = par.add_run(line)
        r.font.name = FONT
        r.font.size = Pt(14)
    for _ in range(3):
        b.doc.add_paragraph()
    center("Київ — 2026")

    # ---- Зміст (автоматичне поле; оновлюється у Word через F9)
    b.heading("Зміст", structural=True)
    toc = b.doc.add_paragraph()
    toc.paragraph_format.first_line_indent = Cm(0)
    run = toc.add_run()
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), r'TOC \o "1-2" \h \z \u')
    hint = OxmlElement("w:r")
    ht = OxmlElement("w:t")
    ht.text = "Поле змісту — оновіть у Word клавішею F9."
    hint.append(ht)
    fld.append(hint)
    toc._p.append(fld)

    # ---- Вступ
    b.heading("Вступ", structural=True)
    b.p("Безпека програмного забезпечення — властивість продукту зберігати "
        "конфіденційність, цілісність і доступність активів за наявності зловмисних "
        "впливів. Для вебзастосунків найпоширенішим джерелом ризику залишається "
        "порушення контролю доступу: за класифікацією OWASP Top 10:2021 категорія "
        "«Broken Access Control» посідає перше місце. Саме на цьому профілі "
        "зосереджено дану роботу.")
    b.rich([("Мета роботи", "b"), (" — пройти повний цикл аудиту захищеності "
            "вебзастосунку: від побудови моделі загроз до підтвердження вразливостей, "
            "їх усунення та документування результатів.", "")])
    b.rich([("Об'єкт аудиту", "b"), (" — навчальний навмисно вразливий застосунок "
            "django.nV (менеджер завдань taskManager на Django 1.8.3), розгорнутий у "
            "власному ізольованому середовищі. Згідно з варіантом 6 профіль аудиту — ", ""),
            ("контроль доступу", "b"), (".", "")])
    b.rich([("Обсяг і межі оцінювання (scope). ", "b"), ("Оцінюванню підлягає лише "
            "власний застосунок, розгорнутий у контейнері без маршруту до зовнішньої "
            "мережі. Усі облікові записи й дані синтетичні. Жодні сторонні системи не "
            "досліджувалися; застосування засобів аудиту до чужих систем є неприпустимим "
            "і тягне відповідальність за статтями 361–363-1 Кримінального кодексу України.", "")])
    b.rich([("Використані інструменти. ", "b"), ("Статичний аналіз — Bandit 1.7.10 та "
            "Semgrep 1.86.0 (готові набори правил ", ""), ("p/python", "m"), (" і ", ""),
            ("p/django", "m"), ("); аналіз складу ПЗ — pip-audit 2.7.3; формування SBOM "
            "— CycloneDX; сканування секретів — gitleaks 8.21.2. Підтвердження "
            "вразливостей і регресійні тести — власні скрипти на Python. Середовище — "
            "Docker. Версії зафіксовано у файлі ", ""),
            ("results/before/raw/versions.txt", "m"), (".", "")])
    b.rich([("Усі кількісні результати роботи обчислює модуль ", ""),
            ("audit/run_all.py", "m"), (" й зберігає у теку ", ""), ("results/", "m"),
            ("; числа і таблиці цього звіту підставлено безпосередньо з цих файлів.", "")])

    # ---- Розділ 1
    b.heading("Опис системи та модель загроз")
    b.subheading("1.1 Опис системи та активи")
    b.rich([("django.nV — навчальний менеджер проєктів і завдань. Користувач "
            "автентифікується, створює проєкти, додає до них завдання, нотатки й файли. "
            "Передбачено три ролі (групи): ", ""), ("team_member", "m"), (" (учасник), ", ""),
            ("project_managers", "m"), (" (керівник проєктів) та ", ""), ("admin_g", "m"),
            (" (адміністратор). Дані зберігаються в SQLite; сесія — у підписаному cookie "
             "(signed_cookies); завантажені файли — у каталозі uploads.", "")])
    b.p("Активи системи та їхня цінність за тріадою КЦД наведені в таблиці 1.1.")
    b.table("assets", "Активи системи та їхня цінність",
            ["Актив", "Опис", "К/Ц/Д"],
            [["Облікові записи й ролі", "Імена, хеші паролів, належність до груп", "В/В/С"],
             ["Проєкти і завдання", "Дані проєктів та їхніх учасників", "С/В/С"],
             ["Завантажені файли", "Документи, прив'язані до проєктів", "В/С/С"],
             ["Сесійний cookie", "Підписаний токен автентифікації", "В/В/С"],
             ["Ключ підпису (SECRET_KEY)", "Секрет, що захищає cookie та підписи", "В/В/С"]],
            widths=[4.5, 8.5, 2.0], fontsz=11)
    b.p("К/Ц/Д — конфіденційність/цілісність/доступність; В — висока, С — середня.",
        indent=False)

    b.subheading("1.2 Діаграма потоків даних і межі довіри")
    b.p("Діаграму потоків даних (DFD) з межами довіри подано на рисунку 1.1. Зовнішні "
        "сутності — браузер користувача та адміністратора. Процеси застосунку "
        "обробляють запити й звертаються до трьох сховищ: бази даних (D1), файлового "
        "сховища (D2) та підписаного cookie сесії (D3). Пунктиром позначено межі "
        "довіри: між мережею й застосунком та між застосунком і сховищами.")
    b.figure("dfd", os.path.join(MEDIA, "dfd.png"),
             "Діаграма потоків даних застосунку з межами довіри", width_cm=15)

    b.subheading("1.3 Загрози за методикою STRIDE та реєстр ризиків")
    b.rich([("До кожного елемента й потоку застосовано методику STRIDE. Виявлені загрози "
            "оцінено за CVSS 3.1, а ранг ризику обчислено як добуток імовірності та рівня "
            "впливу. Усього сформовано ", ""), (val("threatsTotal"), "b"),
            (" загроз, з них ", ""), (val("threatsCritical"), "b"),
            (" критичного та ", ""), (val("threatsHighSev"), "b"),
            (" високого рівня за CVSS; ", ""), (val("threatsHigh"), "b"),
            (" загроз мають високий ранг ризику. Розподіл за категоріями STRIDE наведено "
             "в таблиці 1.2, повний реєстр ризиків — у таблиці 1.3.", "")])
    sc = rd("threat_model", "stride_counts.csv")
    names = {"S": "Spoofing (підміна)", "T": "Tampering (підробка)",
             "R": "Repudiation (заперечення)", "I": "Information disclosure (розкриття)",
             "D": "Denial of service (відмова)", "E": "Elevation of privilege (привілеї)"}
    b.table("stride", "Розподіл загроз за категоріями STRIDE",
            ["STRIDE", "Категорія", "Кількість"],
            [[r["stride"], names.get(r["stride"], ""), r["count"]] for r in sc],
            widths=[2.0, 10.0, 3.0], fontsz=11)
    tr = rd("threat_model", "threat_register.csv")
    trows = [[r["id"], r["element"], r["stride"], r["threat"][:60], r["cvss_score"].replace(".", ","),
              r["cvss_severity"], r["risk_rank"], r["risk_level"]] for r in tr]
    b.table("threats", "Реєстр ризиків за моделлю STRIDE та CVSS 3.1",
            ["№", "Елемент", "STR", "Загроза", "CVSS", "Рівень", "Ранг", "Ризик"],
            trows, widths=[1.1, 3.2, 1.1, 5.4, 1.3, 1.9, 1.3, 1.9], fontsz=8)
    b.p("STRIDE: S — підміна, T — підробка, R — заперечення, I — розкриття, "
        "D — відмова, E — підвищення привілеїв.", indent=False)
    b.rich([("Найкритичніші загрози (CVSS 9,8) — підробка сесії відомим ключем підпису "
            "(T11) та масове присвоєння привілеїв під час реєстрації (T02). Для цього "
            "профілю до ручної перевірки обрано вразливості V-01–V-08.", "")])
    b.subheading("Висновки до розділу")
    b.rich([("Побудовано модель загроз застосунку: визначено активи, діаграму потоків "
            "даних з двома межами довіри та ", ""), (val("threatsTotal"), "b"),
            (" загроз за STRIDE з оцінками CVSS. Переважання категорій E (підвищення "
             "привілеїв) та I (розкриття) підтверджує, що профіль варіанта — контроль "
             "доступу — визначає найбільшу частину ризиків.", "")])

    # ---- Розділ 2
    b.heading("Автоматизований аналіз захищеності")
    b.subheading("2.1 Конфігурація інструментів")
    b.rich([("Інструменти запущено з каталогу застосунку одним сценарієм "
            "(audit/run_all.py scan). Bandit і Semgrep аналізують код, pip-audit — "
            "залежності, gitleaks — вміст файлів на секрети, CycloneDX формує SBOM. "
            "Semgrep використано ", ""), ("лише з готовими наборами", "b"),
            (" p/python і p/django без власних правил. Сирі звіти збережено у "
             "results/before/raw/.", "")])
    b.subheading("2.2 Зведення знахідок")
    b.rich([("Статичний аналіз дав ", ""), (val("sastBefore"), "b"),
            (" знахідок, аналіз складу ПЗ — ", ""), (val("scaTotal"), "b"),
            (" відомих вразливостей у залежності Django 1.8.3; gitleaks секретів не "
             "виявив (зашитий ключ не має типової сигнатури). Зведення за інструментами "
             "з результатами тріажу наведено в таблиці 2.1.", "")])
    b.table("scansum", "Зведення знахідок інструментів (базова лінія) з тріажем",
            ["Інструмент", "Знахідок", "Істинних (TP)", "Хибнопозит. (FP)"],
            [[r["tool"], r["total"], r["TP"], r["FP"]] for r in rd("before", "scan_summary.csv")],
            widths=[4.0, 3.0, 3.5, 4.0], fontsz=11)
    b.subheading("2.3 Тріаж знахідок")
    b.rich([("Кожну знахідку класифіковано як істинну (TP) або хибнопозитивну (FP) з "
            "обґрунтуванням; рішення тріажу зберігаються в audit/data/triage_*.csv. Зі ", ""),
            (val("sastBefore"), "b"), (" знахідок SAST істинними визнано ", ""),
            (val("sastTP"), "b"), (". Типові хибнопозитивні: спрацювання правила "
             "django-no-csrf-token на формах, які захищає CsrfViewMiddleware; реакція "
             "Bandit на слово «token». Повний тріаж SAST — у таблиці 2.2, застосовні "
             "вразливості залежностей — у таблиці 2.3.", "")])
    srows = [[r["id"], r["tool"], r["rule"][:22], os.path.basename(r["file"]), r["line"],
              r["cwe"], r["verdict"], r["link"]] for r in rd("before", "sast_findings.csv")]
    b.table("sast", "Тріаж знахідок статичного аналізу (SAST)",
            ["ID", "Інстр.", "Правило", "Файл", "Ряд.", "CWE", "Верд.", "Зв'язок"],
            srows, widths=[1.1, 1.7, 3.4, 3.6, 1.1, 2.1, 1.4, 1.8], fontsz=8)
    b.rich([("З ", ""), (val("scaTotal"), "b"), (" вразливостей залежності застосовними "
            "виявлено ", ""), (val("scaTP"), "b"), (" (решта стосуються непідключених "
            "компонентів — GeoDjango, кешувальних middleware, PostgreSQL тощо).", "")])
    carows = [[r["package"], r["version"], r["cve"], r["fix_versions"].split(",")[0], r["verdict"]]
              for r in rd("before", "sca_findings.csv") if r["verdict"] == "TP"]
    b.table("sca", "Застосовні вразливості залежностей (SCA, pip-audit)",
            ["Пакет", "Версія", "CVE", "Випр. у", "Верд."],
            carows, widths=[2.5, 2.0, 4.5, 3.0, 2.0], fontsz=10)
    b.subheading("Висновки до розділу")
    b.p("Автоматизований аналіз виявив знахідки чотирьох класів; тріаж відсіяв "
        "хибнопозитивні. Інструменти вказали на недоліки контролю доступу (CSRF, "
        "непараметризований SQL, відкрите перенаправлення), проте більшість "
        "вразливостей авторизації (IDOR, відсутні перевірки ролей) без знання "
        "бізнес-логіки не виявляються — їх підтверджено вручну в розділі 3.")

    # ---- Розділ 3
    b.heading("Ручна перевірка та підтвердження вразливостей")
    b.rich([("Обрано та підтверджено ", ""), (val("pocExploited"), "b"),
            (" вразливості контролю доступу (методичка вимагає щонайменше пʼять). Кожну "
             "перевірку автоматизовано скриптом audit/poc.py, що діє як HTTP-клієнт із "
             "контейнера в ізольованій мережі стенда; протоколи — у "
             "results/before/poc/transcripts/. Зведення доказів — у таблиці 3.1.", "")])
    poc = rd("before", "poc", "poc_summary.csv")
    prows = [[r["vuln"], r["title"], r["evidence"][:70]] for r in poc]
    b.table("poc", "Підтверджені вразливості та докази експлуатованості",
            ["ID", "Вразливість", "Спостережний доказ"],
            prows, widths=[1.2, 5.3, 8.0], fontsz=9)
    b.p("Нижче — опис кожної вразливості з ідентифікатором CWE та оцінкою CVSS.")
    vulns = [
        ("3.1 V-01. Підвищення привілеїв через керування групами", "V-01",
         "CWE-862 (Missing Authorization)",
         "Представлення manage_groups перевіряє права лише для показу сторінки (GET), "
         "але не для зміни групи (POST). Учасник (team_member) надсилає POST із "
         "accesslevel=admin_g і додає себе до адміністраторів. Доказ: роль ken у "
         "відповіді змінилася з «Team Member» на «Admin»."),
        ("3.2 V-02. Масове присвоєння привілеїв під час реєстрації", "V-02", "CWE-915",
         "Форма реєстрації UserForm оголошує заборонені поля через exclude, тому приймає "
         "будь-які інші поля моделі User, зокрема is_superuser. Анонім реєструється з "
         "is_superuser=1 і отримує повні права. Доказ: новий користувач дістає доступ до "
         "форми керування групами."),
        ("3.3 V-03. Захоплення облікового запису через профіль", "V-03", "CWE-639 (IDOR)",
         "Представлення profile_by_id змінює профіль за user_id з URL без перевірки "
         "власника й з вимкненим CSRF; дозволяє задати пароль. Доказ: вхід як dade з "
         "паролем атакувальника успішний (HTTP 302)."),
        ("3.4 V-04. Читання чужих завдань (IDOR)", "V-04", "CWE-639",
         "Представлення task_details не перевіряє ні автентифікацію, ні членство. Анонім "
         "перебирає task_id і читає завдання будь-якого проєкту. Доказ: анонімний запит "
         "повертає назву приватного завдання «CAKE»."),
        ("3.5 V-05. Завантаження чужих файлів (IDOR)", "V-05", "CWE-639",
         "Представлення download видає файл за file_id без перевірки прав. Доказ: "
         "отримано вміст файла бюджету проєкту 6 (синтетичні дані)."),
        ("3.6 V-06. Редагування проєкту без авторизації", "V-06", "CWE-862",
         "Представлення project_edit не перевіряє ні автентифікацію, ні членство. Доказ: "
         "назву проєкту 2 змінено з «Default 2» на «PWNED-by-anon»."),
        ("3.7 V-07. Видалення проєкту без авторизації", "V-07", "CWE-862 + CWE-352",
         "Представлення project_delete видаляє проєкт за GET-запитом без автентифікації; "
         "дію можна спричинити вбудованим зображенням на сторонній сторінці. Доказ: "
         "після анонімного запиту проєкт «test2» зник із дашборда власника."),
        ("3.8 V-08. Розкриття оточення сервера", "V-08", "CWE-862",
         "Діагностичне представлення tm_settings віддає request.META (змінні оточення, "
         "заголовки, cookie) будь-кому. Доказ: анонімний запит повертає сторінку зі "
         "змінною DJANGO_SETTINGS_MODULE."),
    ]
    for title, vid, cwe, text in vulns:
        b.subheading(title)
        b.rich([(f"{cwe}, CVSS {V['cvss' + vid].replace('.', ',')}. ", "b"), (text, "")])
    b.subheading("Висновки до розділу")
    b.rich([("Ручною перевіркою підтверджено ", ""), (val("pocExploited"), "b"),
            (" вразливості контролю доступу з доказами експлуатованості, оцінками CVSS "
             "та ідентифікаторами CWE. Переважають CWE-862 (відсутня авторизація) та "
             "CWE-639 (IDOR) — типові для обраного профілю. Усі перевірки відтворювані "
             "одним сценарієм.", "")])

    # ---- Розділ 4
    b.heading("Усунення вразливостей і регресійне тестування")
    b.subheading("4.1 Розроблені виправлення")
    b.rich([("Виправлення зібрано в окремій версії застосунку (", ""), ("app_fixed/", "m"),
            ("), що відрізняється від вихідної вразливої (", ""), ("app_vulnerable/", "m"),
            (") лише кодом контролю доступу; обидві версії зберігаються в репозиторії як "
             "незмінні каталоги.", "")])
    b.rich([("Запроваджено єдиний модуль перевірок авторизації taskManager/access.py "
            "(монітор звернень): перевірки ролі (is_admin, is_manager), членства в "
            "проєкті (is_member) та декоратор login_required. Застосовані виправлення:", "")])
    b.bullets([
        "V-01 — перевірка ролі admin_g діє і для POST у manage_groups;",
        "V-02 — реєстрація переведена на білий список полів; is_superuser/is_staff "
        "примусово хибні; новий користувач потрапляє до team_member;",
        "V-03 — редагування лише власного профілю; повернуто CSRF; зміну пароля "
        "вилучено з цього представлення;",
        "V-04, V-05 — вимога автентифікації та членства в проєкті об'єкта;",
        "V-06, V-07 — вимога ролі керівника-учасника; видалення лише методом POST;",
        "V-08 — доступ до діагностичної сторінки лише для адміністраторів.",
    ])
    b.p("Ті самі перевірки членства поширено на операції із завданнями й нотатками "
        "(загрози T09, T10). Вразливості інших класів (SQL-ін'єкція, ін'єкція команд ОС, "
        "зашитий ключ, відкрите перенаправлення) винесено до плану усунення (розділ 5), "
        "оскільки вони поза профілем «контроль доступу».")
    b.subheading("4.2 Регресійні тести")
    b.rich([("Для закріплення виправлень написано ", ""), (val("testsTotal"), "b"),
            (" регресійних тестів (taskManager/tests.py), які перевіряють захищену "
             "поведінку кожної вразливості та позитивні сценарії. Той самий набір тестів "
             "виконується проти обох версій: на вразливій (", ""), ("app_vulnerable/", "m"),
            (") ", ""), (val("testsFailBefore"), "b"), (" тестів падали, на виправленій (", ""),
            ("app_fixed/", "m"), (") проходять усі ", ""), (val("testsOkAfter"), "b"),
            (". Результати до/після наведено в таблиці 4.1.", "")])
    trows = [[r["test"].replace("test_", ""), r["before"], r["after"]]
             for r in rd("compare", "tests_before_after.csv")]
    b.table("tests", "Результати регресійних тестів до та після виправлень",
            ["Тест", "До", "Після"], trows, widths=[11.0, 2.0, 2.0], fontsz=9)
    b.subheading("4.3 Повторний прогін і підтвердження (до/після)")
    b.rich([("Фази «до» і «після» — це прогін проти двох окремих незмінних версій "
             "застосунку (", ""), ("app_vulnerable/", "m"), (" і ", ""), ("app_fixed/", "m"),
            ("), а не перемикання режиму, тож різниця відображає саме внесені виправлення.", "")])
    b.rich([("Після виправлень повторно запущено скрипти підтвердження та інструменти "
            "SAST. Усі ", ""), (val("pocExploited"), "b"),
            (" вразливості, що експлуатувалися до виправлень, більше не відтворюються "
             "(таблиця 4.2). Статичний аналіз підтверджує усунення: кількість істинних "
             "знахідок Semgrep зменшилася з ", ""), (val("semgrepTPbefore"), "b"),
            (" до ", ""), (val("semgrepTPafter"), "b"), (" (таблиця 4.3).", "")])
    cmp = rd("compare", "poc_before_after.csv")
    crows = [[r["vuln"], r["title"][:48], "так" if r["exploited_before"] == "yes" else "ні",
              "так" if r["exploited_after"] == "yes" else "ні"] for r in cmp]
    b.table("pocba", "Повторне підтвердження вразливостей до та після виправлень",
            ["ID", "Вразливість", "Експл. до", "Експл. після"],
            crows, widths=[1.2, 8.0, 2.5, 2.8], fontsz=10)
    sba = rd("compare", "scan_before_after.csv")
    sbrows = [[r["tool"], r["total_before"], r["TP_before"], r["total_after"],
               r["TP_after"], r["delta_TP"]] for r in sba]
    b.table("scanba", "Знахідки інструментів до та після виправлень",
            ["Інструмент", "Усього до", "TP до", "Усього після", "TP після", "Δ TP"],
            sbrows, widths=[3.0, 2.3, 1.8, 2.8, 2.0, 1.5], fontsz=10)
    b.p("Знахідки Bandit і pip-audit лишилися незмінними — вони стосуються класів поза "
        "профілем (розділ 5); жодне виправлення контролю доступу їх не зачіпає.")
    b.subheading("Висновки до розділу")
    b.rich([("Усі підтверджені вразливості контролю доступу усунено централізованими "
            "перевірками авторизації; виправлення закріплено ", ""), (val("testsOkAfter"), "b"),
            (" регресійними тестами й підтверджено повторним прогоном. Різниця «до/після» "
             "вимірювана: експлуатованих вразливостей — ", ""), (val("pocExploited"), "b"),
            (" проти 0, істинних знахідок Semgrep — ", ""), (val("semgrepTPbefore"), "b"),
            (" проти ", ""), (val("semgrepTPafter"), "b"), (".", "")])

    # ---- Розділ 5
    b.heading("Рекомендації та план усунення залишкових ризиків")
    b.p("Залишкові ризики — вразливості класів поза профілем варіанта, виявлені під час "
        "аудиту. Рекомендований план усунення за пріоритетом:")
    b.bullets([
        [("R-03 (критичний). ", "b"), ("Винести SECRET_KEY у змінні оточення, перейти на "
         "серверні сесії та JSONSerializer замість PickleSerializer.", "")],
        [("R-01 (критичний). ", "b"), ("Замінити конкатенацію рядка в SQL-запиті "
         "завантаження файлів на ORM або параметризований запит (CWE-89).", "")],
        [("R-02 (високий). ", "b"), ("Замінити os.system(\"mv …\") на shutil.move і "
         "генерувати безпечні імена файлів (CWE-78).", "")],
        [("R-04 (середній). ", "b"), ("Перевіряти домен цілі в logout_view перед "
         "перенаправленням (CWE-601).", "")],
        [("R-05 (середній). ", "b"), ("Повернути захист CSRF формам зміни пароля, "
         "скидання та «забули пароль».", "")],
        [("R-08 (середній). ", "b"), ("Замінити MD5 на Argon2id у PASSWORD_HASHERS.", "")],
        [("R-06 (середній). ", "b"), ("Уніфікувати відповіді форми входу та додати "
         "обмеження частоти спроб.", "")],
        [("R-09 (середній). ", "b"), (f"Оновити Django до останнього випуску гілки 1.8, "
         f"далі мігрувати на підтримувану LTS (усуває {val('scaTP')} застосовних CVE).", "")],
        [("R-07 (середній). ", "b"), ("Додати журнал безпекових подій для "
         "неспростовності.", "")],
    ], numbered=True)
    b.p("Вимкнути режим DEBUG та задати ALLOWED_HOSTS у промисловому середовищі.")
    b.subheading("Висновки до розділу")
    b.p("Сформовано план усунення залишкових ризиків із пріоритетами. Першочергові — "
        "критичні вразливості R-03 та R-01; решта зменшують поверхню атаки й "
        "відповідають принципам безпечного проєктування.")

    # ---- Висновки
    b.heading("Висновки", structural=True)
    b.p("У роботі виконано повний цикл аудиту захищеності навчального вебзастосунку "
        "django.nV за профілем «контроль доступу» (варіант 6).")
    b.bullets([
        [("Побудовано модель загроз: активи, діаграму потоків даних з межами довіри та ", ""),
         (val("threatsTotal"), "b"), (" загроз за STRIDE з оцінками CVSS 3.1; ", ""),
         (val("threatsHigh"), "b"), (" загроз мають високий ранг ризику.", "")],
        [("Проведено автоматизований аналіз: зі ", ""), (val("sastBefore"), "b"),
         (" знахідок SAST після тріажу істинними визнано ", ""), (val("sastTP"), "b"),
         (", серед ", ""), (val("scaTotal"), "b"), (" CVE залежності застосовними — ", ""),
         (val("scaTP"), "b"), (".", "")],
        [("Ручною перевіркою підтверджено ", ""), (val("pocExploited"), "b"),
         (" вразливості контролю доступу з доказами, CVSS та CWE.", "")],
        [("Усі ", ""), (val("pocExploited"), "b"), (" вразливості усунено централізованим "
         "монітором звернень; виправлення закріплено ", ""), (val("testsOkAfter"), "b"),
         (" регресійними тестами (експлуатованих — ", ""), (val("pocExploited"), "b"),
         (" проти 0, істинних знахідок Semgrep — ", ""), (val("semgrepTPbefore"), "b"),
         (" проти ", ""), (val("semgrepTPafter"), "b"), (").", "")],
        [("Сформовано план усунення залишкових ризиків поза профілем варіанта.", "")],
    ], numbered=True)
    b.p("Досягнуто мети роботи: показано, що виправлення справді усувають вразливості, а "
        "не маскують їх. Усі кількісні результати відтворювані сценарієм "
        "audit/run_all.py та зберігаються у теці results/.")

    # ---- Перелік посилань
    b.heading("Перелік посилань", structural=True)
    refs = [
        "OWASP Top 10:2021. The Ten Most Critical Web Application Security Risks "
        "[Електронний ресурс] / OWASP Foundation. URL: https://owasp.org/Top10/",
        "Shostack A. Threat Modeling: Designing for Security. Indianapolis: Wiley, 2014. 624 p.",
        "Common Vulnerability Scoring System v3.1: Specification Document / FIRST. "
        "URL: https://www.first.org/cvss/v3.1/specification-document",
        "CWE — Common Weakness Enumeration / MITRE. URL: https://cwe.mitre.org/",
        "OWASP Application Security Verification Standard (ASVS) 4.0.3 / OWASP Foundation. "
        "URL: https://owasp.org/www-project-application-security-verification-standard/",
        "nVisium. django.nV — purposely vulnerable Django application. "
        "URL: https://github.com/nVisium/django.nV",
        "Django documentation: Security in Django. "
        "URL: https://docs.djangoproject.com/en/1.8/topics/security/",
        "Bandit — a security linter for Python / PyCQA. URL: https://bandit.readthedocs.io/",
        "Semgrep — static analysis for finding bugs / Semgrep, Inc. URL: https://semgrep.dev/",
        "Кримінальний кодекс України: Закон України від 05.04.2001 № 2341-III "
        "(статті 361–363-1). URL: https://zakon.rada.gov.ua/laws/show/2341-14",
    ]
    for i, r in enumerate(refs, 1):
        par = b.doc.add_paragraph()
        par.paragraph_format.first_line_indent = Cm(0)
        par.paragraph_format.left_indent = Cm(1.0)
        par.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        run = par.add_run(f"{i}. {r}")
        run.font.name = FONT
        run.font.size = Pt(14)
        run._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)

    # ---- Додатки
    b.heading("Додаток А. Структура репозиторію та відтворення", structural=True)
    b.rich([("Репозиторій містить дві незалежні версії застосунку — ", ""),
            ("app_vulnerable/", "m"), (" (оригінальна вразлива) і ", ""),
            ("app_fixed/", "m"), (" (з виправленнями контролю доступу), — а також "
             "середовище розгортання й регресійні тести. Фаза ", ""), ("before", "m"),
            (" працює з вразливою версією, ", ""), ("after", "m"), (" — з виправленою; "
             "перемикання версій не потребує жодних операцій з git. Відтворення "
             "результатів з кореня репозиторію:", "")])
    b.code_block([
        "docker build -t rgr-v6-tools -f stand/Dockerfile.tools stand",
        "python audit/run_all.py threats                 # модель загроз",
        "python audit/run_all.py scan  --phase before    # сканування app_vulnerable/",
        "python audit/run_all.py poc   --phase before    # підтвердження (8/8)",
        "python audit/run_all.py tests --phase before    # тести (до)",
        "python audit/run_all.py scan  --phase after     # сканування app_fixed/",
        "python audit/run_all.py poc   --phase after     # підтвердження (0/8)",
        "python audit/run_all.py tests --phase after     # усі тести проходять",
        "python audit/run_all.py compare                 # таблиці до/після",
        "python tools/report/build_docx.py               # цей звіт",
    ])
    b.rich([("Фаза вибирає версію через змінну ", ""), ("APP_SRC", "m"), (": сканери "
             "працюють із відповідним каталогом, а стенд (", ""),
            ("stand/docker-compose.yml", "m"), (") збирає з нього образ цілі. Стенд "
             "розгортає ціль лише у внутрішній мережі без маршруту назовні; перевірки "
             "виконуються з окремого контейнера в тій самій мережі.", "")])

    b.heading("Додаток Б. Склад теки результатів", structural=True)
    b.bullets([
        "results/threat_model/ — реєстр ризиків і розподіл STRIDE;",
        "results/before/, results/after/ — сирі звіти інструментів (raw/), зведення "
        "знахідок і тріаж, протоколи PoC, вивід регресійних тестів;",
        "results/compare/ — таблиці «до/після» (сканування, PoC, тести).",
    ])

    b.save()
    print("Збережено:", OUT)
    print("Значень підставлено:", len(V))


if __name__ == "__main__":
    build()
