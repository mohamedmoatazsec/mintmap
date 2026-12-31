"""`--settings MODULE`: analyse one settings module instead of every one the project has."""
import ast
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mm_testutil import accept_all, read, scan, write  # noqa: E402
from mintmap import cli  # noqa: E402

FILES = {
    "manage.py": 'import os\nos.environ.setdefault("DJANGO_SETTINGS_MODULE", "shop.settings.dev")\n',
    "shop/__init__.py": "",
    "shop/settings/__init__.py": "",
    "shop/settings/base.py": (
        'INSTALLED_APPS = ["django.contrib.auth", "django.contrib.sessions", "shop"]\n'
        'MIDDLEWARE = ["django.contrib.sessions.middleware.SessionMiddleware",\n'
        '              "django.contrib.auth.middleware.AuthenticationMiddleware"]\n'
        'ROOT_URLCONF = "shop.urls"\n'),
    "shop/settings/dev.py": 'from .base import *  # noqa\nAUTHENTICATION_BACKENDS = ["shop.backends.DevBackend"]\n',
    "shop/settings/prod.py": (
        "from .base import *  # noqa\n"
        'AUTHENTICATION_BACKENDS = ["django.contrib.auth.backends.ModelBackend"]\n'),
    "shop/settings/eu.py": "from .prod import *  # noqa\n",
    "shop/urls.py": "urlpatterns = []\n",
    "shop/backends.py": ("class DevBackend:\n"
                         "    def authenticate(self, request, username=None, password=None):\n"
                         "        return None\n"),
}
COVERAGE_REGRESSION = 32


class SettingsOptionTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="mintmap-settings-")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        for rel, text in FILES.items():
            write(self.root, rel, text)

    def run_cli(self, cmd, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main([cmd, self.root, *args])
        return code, out.getvalue(), err.getvalue()

    def report(self, *args):
        path = os.path.join(self.root, "report.json")
        self.assertEqual(self.run_cli("scan", "--json", path, *args)[0], 0)
        return json.loads(read(self.root, "report.json"))

    def backends(self, report):
        group = next(g for g in report["settings_groups"] if g["id"] == "settings:AUTHENTICATION_BACKENDS")
        return [ast.literal_eval(item) for item in group["items"]["AUTHENTICATION_BACKENDS"]]

    def accept(self):
        lock = json.loads(read(self.root, "mintmap.lock"))
        accept_all(lock)
        write(self.root, "mintmap.lock", json.dumps(lock))

    def test_only_the_named_module_is_analysed(self):
        rep = self.report("--settings", "shop.settings.prod")      # eu.py star-imports it
        self.assertEqual(rep["coverage"]["settings_modules"], ["shop.settings.prod"])
        self.assertEqual(rep["coverage"]["root_urlconfs"], ["shop.urls"])
        self.assertEqual(self.backends(rep), ["django.contrib.auth.backends.ModelBackend"])
        self.assertFalse({g["type"] for g in rep["coverage"]["gaps"]}
                         & {"conflicting_setting", "settings_module_ambiguous", "settings_module_missing"})

    def test_without_the_option_every_leaf_module_is_analysed(self):
        rep = self.report()
        self.assertEqual(rep["coverage"]["settings_modules"], ["shop.settings.dev", "shop.settings.eu"])
        self.assertEqual(rep["paths"], scan(self.root)["paths"])
        self.assertIn("shop.backends.DevBackend", self.backends(rep))

    def test_diff_with_another_module_is_a_coverage_regression(self):
        prod = ("--settings", "shop.settings.prod")
        self.assertEqual(self.run_cli("init", *prod)[0], 0)
        self.accept()
        code, out, _ = self.run_cli("diff", *prod)
        self.assertEqual(code, 0, out)
        for other in ((), ("--settings", "shop.settings.dev")):
            code, out, _ = self.run_cli("diff", *other)
            self.assertTrue(code & COVERAGE_REGRESSION, out)
            self.assertIn("settings/URLconf roots changed: ['shop.settings.prod']", out)

        # `update` moves the lock to the other module
        self.assertEqual(self.run_cli("update", "--settings", "shop.settings.dev")[0], 0)
        self.accept()
        self.assertEqual(self.run_cli("diff", "--settings", "shop.settings.dev")[0], 0)

    def test_a_module_the_project_does_not_have_is_an_error(self):
        for name in ("shop.settings.live", "shop/settings/prod.py", ""):
            code, _, err = self.run_cli("init", "--settings", name)
            self.assertEqual(code, cli.EXIT_ERROR, name)
            self.assertIn("--settings", err)
        self.assertFalse(os.path.exists(os.path.join(self.root, "mintmap.lock")))


if __name__ == "__main__":
    unittest.main()
