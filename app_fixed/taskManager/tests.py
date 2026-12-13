"""Регресійні тести контролю доступу (РГР, варіант 6).

Кожен тест закріплює захищену поведінку для підтвердженої вразливості V-xx:
на вразливій версії тест падав, після виправлення — проходить і не дає дефекту
повернутися. Запуск: python manage.py test taskManager
"""
from django.contrib.auth.models import Group, User
from django.test import TestCase
from django.utils import timezone

from taskManager.models import File, Project, Task

PW = "test-pw-2026"


class AccessControlTests(TestCase):
    def setUp(self):
        self.g_admin = Group.objects.create(name="admin_g")
        self.g_pm = Group.objects.create(name="project_managers")
        self.g_tm = Group.objects.create(name="team_member")

        self.admin = User.objects.create_user("admin", "a@x.test", PW)
        self.admin.is_superuser = self.admin.is_staff = True
        self.admin.groups.add(self.g_admin)
        self.admin.save()

        self.chris = self._user("chris", self.g_pm)   # керівник, учасник proj
        self.ken = self._user("ken", self.g_tm)       # учасник proj
        self.dade = self._user("dade", self.g_tm)     # сторонній користувач

        self.proj = Project.objects.create(title="punks", text="t",
                                           start_date=timezone.now())
        self.proj.users_assigned.add(self.chris, self.ken)
        self.other = Project.objects.create(title="other", text="t",
                                            start_date=timezone.now())
        self.other.users_assigned.add(self.dade)

        self.task = Task.objects.create(project=self.proj, text="secret-body",
                                        title="CAKE", start_date=timezone.now())
        self.file = File.objects.create(project=self.proj, name="b.txt",
                                        path="/static/taskManager/uploads/b.txt")

    def _user(self, name, group):
        u = User.objects.create_user(name, name + "@x.test", PW)
        u.groups.add(group)
        u.save()
        return u

    def _login(self, name):
        # Застосунок зберігає сесію у підписаному cookie й не має
        # django.contrib.sessions у INSTALLED_APPS, тож Client.login() не працює.
        # Входимо через справжній ендпойнт — так само, як користувач.
        r = self.client.post("/taskManager/login/",
                             {"username": name, "password": PW})
        self.assertEqual(r.status_code, 302)

    # V-01 ----------------------------------------------------------------
    def test_v01_team_member_cannot_self_promote(self):
        self._login("ken")
        self.client.post("/taskManager/manage_groups/",
                         {"userid": str(self.ken.id), "accesslevel": "admin_g"})
        self.assertFalse(User.objects.get(pk=self.ken.id)
                         .groups.filter(name="admin_g").exists())

    def test_v01_admin_can_open_manage_groups(self):
        self._login("admin")
        self.assertEqual(self.client.get("/taskManager/manage_groups/").status_code, 200)

    # V-02 ----------------------------------------------------------------
    def test_v02_registration_ignores_superuser_flag(self):
        self.client.post("/taskManager/register/",
                         {"username": "mallory", "first_name": "M", "last_name": "L",
                          "email": "m@x.test", "password": "Mallory-2026",
                          "is_superuser": "1", "is_staff": "1"})
        u = User.objects.get(username="mallory")
        self.assertFalse(u.is_superuser)
        self.assertFalse(u.is_staff)
        self.assertTrue(u.groups.filter(name="team_member").exists())

    # V-03 ----------------------------------------------------------------
    def test_v03_cannot_edit_other_profile(self):
        self._login("ken")
        r = self.client.post("/taskManager/profile/%d" % self.dade.id,
                             {"email": "attacker@x.test"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(User.objects.get(pk=self.dade.id).email, "dade@x.test")

    def test_v03_can_edit_own_profile(self):
        self._login("ken")
        r = self.client.post("/taskManager/profile/%d" % self.ken.id,
                             {"email": "ken-new@x.test"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(User.objects.get(pk=self.ken.id).email, "ken-new@x.test")

    # V-04 ----------------------------------------------------------------
    def test_v04_task_details_anonymous_redirected(self):
        r = self.client.get("/taskManager/%d/%d/" % (self.proj.id, self.task.id))
        self.assertEqual(r.status_code, 302)

    def test_v04_task_details_non_member_forbidden(self):
        self._login("dade")
        r = self.client.get("/taskManager/%d/%d/" % (self.proj.id, self.task.id))
        self.assertEqual(r.status_code, 403)

    def test_v04_task_details_member_allowed(self):
        self._login("ken")
        r = self.client.get("/taskManager/%d/%d/" % (self.proj.id, self.task.id))
        self.assertEqual(r.status_code, 200)
        self.assertContains(r, "CAKE")

    # V-05 ----------------------------------------------------------------
    def test_v05_download_non_member_forbidden(self):
        self._login("dade")
        self.assertEqual(self.client.get("/taskManager/download/%d/" % self.file.id)
                         .status_code, 403)

    # V-06 ----------------------------------------------------------------
    def test_v06_project_edit_non_member_forbidden(self):
        self._login("dade")
        self.client.post("/taskManager/%d/edit_project/" % self.proj.id,
                         {"title": "PWNED", "text": "x", "project_priority": "1",
                          "project_duedate": "1893456000"})
        self.assertEqual(Project.objects.get(pk=self.proj.id).title, "punks")

    # V-07 ----------------------------------------------------------------
    def test_v07_project_delete_rejects_get(self):
        r = self.client.get("/taskManager/%d/project_delete/" % self.proj.id)
        self.assertEqual(r.status_code, 405)
        self.assertTrue(Project.objects.filter(pk=self.proj.id).exists())

    def test_v07_project_delete_non_member_forbidden(self):
        self._login("dade")
        r = self.client.post("/taskManager/%d/project_delete/" % self.proj.id)
        self.assertEqual(r.status_code, 403)
        self.assertTrue(Project.objects.filter(pk=self.proj.id).exists())

    def test_v07_project_delete_manager_member_allowed(self):
        self._login("chris")
        self.client.post("/taskManager/%d/project_delete/" % self.proj.id)
        self.assertFalse(Project.objects.filter(pk=self.proj.id).exists())

    # V-08 ----------------------------------------------------------------
    def test_v08_settings_non_admin_forbidden(self):
        self._login("ken")
        self.assertEqual(self.client.get("/taskManager/settings/").status_code, 403)

    def test_v08_settings_admin_allowed(self):
        self._login("admin")
        self.assertEqual(self.client.get("/taskManager/settings/").status_code, 200)
