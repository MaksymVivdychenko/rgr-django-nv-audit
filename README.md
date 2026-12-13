# Аудит контролю доступу django.nV (РГР, варіант 6)

Розрахунково-графічна робота з дисципліни «Безпека програмного забезпечення»
(КПІ ім. Ігоря Сікорського, ФІОТ, кафедра ІПІ). Повний цикл аудиту захищеності
навчального вебзастосунку [**django.nV**](https://github.com/nVisium/django.nV)
за профілем **контроль доступу**: від моделі загроз до підтвердження вразливостей,
їх усунення та регресійного закріплення.

> ⚠️ **Навчальний і легальний характер.** django.nV — навмисно вразливий
> застосунок, призначений для тренування. Усі перевірки виконуються локально в
> ізольованому контейнері **без маршруту назовні**; облікові записи й дані —
> синтетичні. Застосування цих засобів до чужих систем неприпустиме.

## Структура репозиторію

| Шлях | Вміст |
|---|---|
| `app_vulnerable/` | оригінальна **вразлива** версія django.nV + регресійні тести |
| `app_fixed/` | **виправлена** версія (той самий код + зміни контролю доступу) |
| `stand/` | ізольований стенд (Docker Compose, образ цілі, seed, nginx) |
| `audit/run_all.py` | генератор результатів: модель загроз, сканування, PoC, тести, порівняння |
| `audit/poc.py` | підтвердження вразливостей (PoC) по HTTP з контейнера-атакувальника |
| `audit/data/` | вхідні дані ручного аналізу: модель загроз STRIDE/CVSS і рішення тріажу |
| `results/` | згенеровані результати: зведені CSV, протоколи PoC, SBOM, версії інструментів |

Дві версії застосунку — окремі незмінні каталоги; фаза `before` працює з
`app_vulnerable/`, `after` — з `app_fixed/`. Перемикання версій **не потребує
операцій з git**.

## Відтворення

Потрібні Docker і Python 3. З кореня репозиторію:

```sh
# образ з інструментами (Bandit, Semgrep, pip-audit, CycloneDX)
docker build -t rgr-v6-tools -f stand/Dockerfile.tools stand

python audit/run_all.py threats                 # модель загроз -> results/
python audit/run_all.py scan  --phase before    # сканування app_vulnerable/
python audit/run_all.py poc   --phase before    # підтвердження (8/8)
python audit/run_all.py tests --phase before    # регресійні тести (до)
python audit/run_all.py scan  --phase after     # сканування app_fixed/
python audit/run_all.py poc   --phase after     # підтвердження (0/8)
python audit/run_all.py tests --phase after     # усі тести проходять
python audit/run_all.py compare                 # таблиці «до/після»
```

Регресійні тести можна запустити й напряму в контейнері будь-якої версії:

```sh
docker compose -f stand/docker-compose.yml build app        # APP_SRC=app_fixed за замовчуванням
docker compose -f stand/docker-compose.yml run --rm app python manage.py test taskManager
```

## Результати

Числа нижче обчислює `audit/run_all.py` і зберігає у `results/` (джерело істини —
CSV-файли, вказані в дужках):

| Показник | Значення |
|---|---|
| Загрози за STRIDE (`results/threat_model/threat_register.csv`) | **18** (4 Critical, 5 High, 9 Medium за CVSS; 15 високого рангу ризику) |
| Знахідки SAST після тріажу (`results/before/scan_summary.csv`) | 24 всього, **19** істинних |
| Вразливості залежностей, застосовні (`results/before/sca_findings.csv`) | 29 всього, **7** застосовних |
| Підтверджено експлуатацією (`results/*/poc/poc_summary.csv`) | **8 → 0** (до → після виправлень) |
| Регресійні тести (`results/*/tests/`) | 11 падінь → **усі 15 проходять** |
| Істинні знахідки Semgrep (`results/compare/scan_before_after.csv`) | **16 → 6** |

Підтверджені вразливості (V-01…V-08) — переважно CWE-639 (IDOR), CWE-862
(відсутня авторизація), CWE-915 (масове присвоєння). Усунено централізованим
монітором авторизації `app_fixed/taskManager/access.py`.

## Інструменти

Bandit, Semgrep (готові набори `p/python`, `p/django`), pip-audit, CycloneDX,
gitleaks — зафіксованих версій (див. `results/*/raw/versions.txt`). PoC і
регресійні тести — власні скрипти на Python.

## Примітка

Повний звіт (ДСТУ 3008:2015, LaTeX/PDF/DOCX) і його збирачі не входять до цього
репозиторію — він містить середовище, код, тести й первинні результати аудиту.
