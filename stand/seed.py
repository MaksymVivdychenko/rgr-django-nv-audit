"""Синтетичні дані стенда поверх фікстур django.nV.

Паролі фікстур невідомі (MD5-хеші), тому задаємо власні тестові паролі.
Усі облікові записи та дані синтетичні; стенд працює лише в ізольованій мережі.
"""
import os
import sys

sys.path.insert(0, "/srv/app")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "taskManager.settings")

import django  # noqa: E402

django.setup()

from django.contrib.auth.models import Group, User  # noqa: E402
from taskManager.models import File, Project  # noqa: E402

# Тестові облікові записи стенда (не використовуються ніде, крім цього стенда).
PASSWORDS = {
    "admin": "Stand-admin-2026",
    "seth": "Stand-seth-2026",
    "chris": "Stand-chris-2026",
    "ken": "Stand-ken-2026",
    "dade": "Stand-dade-2026",
}
ROLES = {  # рольова модель застосунку: admin_g > project_managers > team_member
    "admin": "admin_g",
    "seth": "admin_g",
    "chris": "project_managers",
    "ken": "team_member",
    "dade": "team_member",
}

for name, pwd in PASSWORDS.items():
    u = User.objects.get(username=name)
    u.set_password(pwd)
    u.save()
    grp, _ = Group.objects.get_or_create(name=ROLES[name])
    u.groups.add(grp)

# Конфіденційний файл проєкту 6 («the punks»: chris, ken) — ціль перевірки IDOR на завантаженні.
upload_dir = "/srv/app/taskManager/static/taskManager/uploads"
os.makedirs(upload_dir, exist_ok=True)
with open(os.path.join(upload_dir, "punks_budget.txt"), "w") as fh:
    fh.write("CONFIDENTIAL synthetic budget of project 6: 4200 UAH\n")
File.objects.create(project=Project.objects.get(pk=6), name="punks_budget.txt",
                    path="/static/taskManager/uploads/punks_budget.txt")
print("seed: OK")
