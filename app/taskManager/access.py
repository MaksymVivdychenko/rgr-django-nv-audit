"""Єдині перевірки авторизації (виправлення РГР, профіль «контроль доступу»).

Монітор звернень застосунку: кожна дія над об'єктом проходить через перевірку
ролі та членства в проєкті. Рольова ієрархія: admin_g > project_managers > team_member.
"""
from functools import wraps

from django.conf import settings
from django.shortcuts import redirect


def _auth(user):
    return user.is_authenticated()


def in_group(user, name):
    return _auth(user) and user.groups.filter(name=name).exists()


def is_admin(user):
    return _auth(user) and (user.is_superuser or in_group(user, "admin_g"))


def is_manager(user):
    return is_admin(user) or in_group(user, "project_managers")


def is_member(user, project):
    """Користувач — учасник проєкту (або адміністратор, що бачить усі проєкти)."""
    return _auth(user) and (is_admin(user)
                            or project.users_assigned.filter(pk=user.pk).exists())


def login_required(view):
    """Перенаправляє неавтентифікованого користувача на сторінку входу."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not _auth(request.user):
            return redirect(settings.LOGIN_URL)
        return view(request, *args, **kwargs)
    return wrapper
