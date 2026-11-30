"""Тесты валидатора рецептов: python3 -m unittest discover -s tools/tests -v"""

from __future__ import annotations

import importlib.util
import shutil
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("validate_recipes", REPO / "tools" / "validate_recipes.py")
vr = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules[_spec.name] = vr  # dataclasses разрешают аннотации через sys.modules
_spec.loader.exec_module(vr)


def recipe(name: str, *, build: list[str] | None = None, runtime: list[str] | None = None,
           group: str = "base", extra: str = "") -> str:
    return textwrap.dedent(f"""\
        [package]
        name = "{name}"
        version = "1.0"
        release = 1
        description = "test package {name}"
        license = "MIT"
        group = "{group}"

        [source]
        url = "https://example.org/{name}-1.0.tar.gz"
        sha256 = "{'a' * 64}"

        [dependencies]
        build = {build or []!r}
        runtime = {runtime or []!r}

        [build]
        system = "meson"
        profile = "server-v3"
        """).replace("'", '"') + textwrap.dedent(extra)


class ValidatorTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        shutil.copytree(REPO / "profiles", self.root / "profiles")
        shutil.copytree(REPO / "base", self.root / "base")
        for group in ("core", "desktop", "patches"):
            (self.root / group).mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, rel: str, content: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def edit(self, rel: str, old: str, new: str) -> None:
        path = self.root / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text, f"фрагмент для замены не найден в {rel}")
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def run_validator(self, **kwargs):
        opts = dict(strict=False, online=False, use_shellcheck=True, print_order=False)
        opts.update(kwargs)
        return vr.run(self.root, **opts)

    def assertError(self, rep, fragment: str) -> None:
        self.assertTrue(any(fragment in e for e in rep.errors),
                        f"ожидалась ошибка с '{fragment}', получено: {rep.errors}")


class RealRepositoryTests(ValidatorTestCase):
    def test_repository_is_valid(self):
        rep = self.run_validator(print_order=True)
        self.assertEqual(rep.errors, [])

    def test_build_order_respects_dependencies(self):
        rep = self.run_validator(print_order=True)
        order_line = next(line for line in rep.info if line.startswith("порядок сборки"))
        order = order_line.split(": ", 1)[1].split(" -> ")
        # glibc строится по UAPI-заголовкам из рецепта linux (подпакет linux-headers).
        self.assertLess(order.index("linux"), order.index("glibc"))
        self.assertLess(order.index("glibc"), order.index("mimalloc"))
        self.assertLess(order.index("dinit"), order.index("dinit-chimera"))
        self.assertLess(order.index("dinit-chimera"), order.index("turnstile"))

    def test_strict_mode_reports_unpackaged_dependencies(self):
        rep = self.run_validator(strict=True)
        self.assertError(rep, "зависимость 'clang' пока не имеет рецепта")

    def test_composed_server_flags(self):
        profiles = vr.load_profiles(vr.Report(root=self.root), self.root)
        cflags = profiles["server-v3"].composed("cflags")
        self.assertEqual(cflags[:2], ["-march=x86-64-v3", "-mtune=generic"])
        self.assertIn("-O3", cflags)
        self.assertIn("-flto=thin", cflags)
        native = profiles["native"].composed("cflags")
        self.assertEqual(native[:2], ["-march=native", "-mtune=native"])
        # native наследует группы optimize/lto/hardening из server-v3.
        self.assertIn("-flto=thin", native)
        self.assertIn("-fuse-ld=lld", profiles["native"].composed("ldflags"))


class SyntaxTests(ValidatorTestCase):
    def test_toml_syntax_error_is_reported_once_with_position(self):
        self.write("core/broken/recipe.toml", "[package\nname = 'broken'\n")
        rep = self.run_validator()
        hits = [e for e in rep.errors if "core/broken/recipe.toml" in e and "синтаксическая ошибка TOML" in e]
        self.assertEqual(len(hits), 1)
        self.assertIn("line 1", hits[0])

    def test_unknown_key_is_error(self):
        self.edit("base/dash/recipe.toml", 'release = 1', 'release = 1\nrelase = 2')
        self.assertError(self.run_validator(), "неизвестный ключ 'relase'")

    def test_invalid_apk_version(self):
        self.edit("base/dash/recipe.toml", 'version = "0.5.13.6"', 'version = "0.5.13-6"')
        self.assertError(self.run_validator(), "формату версий apk")


class CycleTests(ValidatorTestCase):
    def test_two_node_cycle(self):
        self.write("core/aaa/recipe.toml", recipe("aaa", group="core", build=["bbb"]))
        self.write("core/bbb/recipe.toml", recipe("bbb", group="core", runtime=["aaa"]))
        rep = self.run_validator()
        self.assertError(rep, "циклическая зависимость: aaa -[build]-> bbb -[runtime]-> aaa")

    def test_cycle_through_provides(self):
        # dash предоставляет "sh"; если dash начнёт зависеть от пакета, которому нужен sh — цикл.
        self.write("core/needs-sh/recipe.toml", recipe("needs-sh", group="core", runtime=["sh"]))
        self.edit("base/dash/recipe.toml", 'runtime = ["glibc"]', 'runtime = ["glibc", "needs-sh"]')
        self.assertError(self.run_validator(), "циклическая зависимость: dash -[runtime]-> needs-sh -[runtime]-> dash")

    def test_cycle_through_subpackage(self):
        # linux-headers — подпакет linux; зависимость linux -> glibc замкнёт цикл.
        self.edit("base/linux/recipe.toml", 'runtime = ["kmod"]', 'runtime = ["kmod", "glibc"]')
        self.assertError(self.run_validator(), "циклическая зависимость: glibc -[build]-> linux -[runtime]-> glibc")

    def test_three_node_cycle_and_no_order(self):
        self.write("core/x1/recipe.toml", recipe("x1", group="core", build=["x2"]))
        self.write("core/x2/recipe.toml", recipe("x2", group="core", build=["x3"]))
        self.write("core/x3/recipe.toml", recipe("x3", group="core", build=["x1"]))
        rep = self.run_validator(print_order=True)
        self.assertError(rep, "x1 -[build]-> x2 -[build]-> x3 -[build]-> x1")
        self.assertFalse(any(line.startswith("порядок сборки") for line in rep.info))

    def test_self_dependency(self):
        self.edit("base/dash/recipe.toml", 'runtime = ["glibc"]', 'runtime = ["glibc", "dash"]')
        self.assertError(self.run_validator(), "пакет зависит сам от себя")


class ForkLinkTests(ValidatorTestCase):
    def test_fork_pointing_to_upstream(self):
        self.edit("base/linux/recipe.toml", 'git = "https://github.com/ru-linux/linux"',
                  'git = "https://github.com/torvalds/linux"')
        rep = self.run_validator()
        self.assertError(rep, "форк 'linux' обязан ссылаться на https://github.com/ru-linux/linux")
        self.assertError(rep, "ссылка на апстрим torvalds/linux")

    def test_fork_wrong_case(self):
        self.edit("base/Limine/recipe.toml", 'git = "https://github.com/ru-linux/Limine"',
                  'git = "https://github.com/ru-linux/limine"')
        self.assertError(self.run_validator(), "форк 'Limine' обязан ссылаться на https://github.com/ru-linux/Limine")

    def test_fork_with_tarball_source(self):
        self.edit("base/dinit/recipe.toml",
                  'git = "https://github.com/ru-linux/dinit"\nbranch = "master"\ncommit = "ff559cbb6929d0ad62744e7aa77cb9eb509aadfc"',
                  f'url = "https://github.com/davmac314/dinit/archive/v0.23.0.tar.gz"\nsha256 = "{"b" * 64}"')
        rep = self.run_validator()
        self.assertError(rep, "'dinit' — форк организации")
        self.assertError(rep, "ссылка на апстрим davmac314/dinit")

    def test_fork_requires_pinned_commit(self):
        self.edit("base/turnstile/recipe.toml", 'commit = "e3413dad386bf72048646f9f9ffd3a8d60e10eb0"', 'commit = "e3413da"')
        self.assertError(self.run_validator(), "[source].commit: обязателен полный SHA-1")

    def test_git_url_with_dot_git_suffix(self):
        self.edit("base/dinit/recipe.toml", 'git = "https://github.com/ru-linux/dinit"',
                  'git = "https://github.com/ru-linux/dinit.git"')
        self.assertError(self.run_validator(), "форк 'dinit' обязан ссылаться")

    def test_unknown_org_repository(self):
        self.write("core/foo/recipe.toml", recipe("foo", group="core").replace(
            f'url = "https://example.org/foo-1.0.tar.gz"\nsha256 = "{"a" * 64}"',
            'git = "https://github.com/ru-linux/foo"\nbranch = "main"\ncommit = "' + "c" * 40 + '"'))
        self.assertError(self.run_validator(), "репозитория ru-linux/foo нет в реестре организации")

    def test_plain_http_primary_url(self):
        self.edit("base/glibc/recipe.toml", 'url = "https://ftp.gnu.org', 'url = "http://ftp.gnu.org')
        self.assertError(self.run_validator(), "[source].url должен использовать https")

    def test_bad_sha256(self):
        self.edit("base/mimalloc/recipe.toml", 'sha256 = "8bc9f820', 'sha256 = "XYZ9f820')
        self.assertError(self.run_validator(), "[source].sha256")


class PolicyTests(ValidatorTestCase):
    def test_mimalloc_requires_override(self):
        self.edit("base/mimalloc/recipe.toml", '"-DMI_OVERRIDE=ON",', '"-DMI_OVERRIDE=OFF",')
        rep = self.run_validator()
        self.assertError(rep, "mimalloc обязан собираться с -DMI_OVERRIDE=ON")

    def test_gnu_toolchain_requires_lto_disabled(self):
        self.edit("base/glibc/recipe.toml", 'flags_disable = ["lto", "hardening"]', 'flags_disable = ["hardening"]')
        self.assertError(self.run_validator(), "тулчейн 'gnu' не поддерживает ThinLTO")

    def test_native_profile_forbidden_for_server_packages(self):
        self.edit("base/dash/recipe.toml", 'profile = "server-v3"', 'profile = "native"')
        self.assertError(self.run_validator(), "scope=local) нельзя использовать для серверной сборки")

    def test_native_variant_must_be_local(self):
        self.edit("base/linux/recipe.toml", 'local_build = true', 'local_build = false')
        rep = self.run_validator()
        self.assertError(rep, "допустим только при local_build = true")
        self.assertError(rep, "вариант 'native' с profile = \"native\" и local_build = true")

    def test_kernel_native_variant_requires_localmodconfig(self):
        self.edit("base/linux/recipe.toml",
                  '\'yes "" | make $KMAKEFLAGS ${LSMOD:+LSMOD="$LSMOD"} localmodconfig\',',
                  "'make $KMAKEFLAGS oldconfig',")
        self.assertError(self.run_validator(), "обязан выполнять make localmodconfig")

    def test_server_profile_policy(self):
        self.edit("profiles/server-v3.toml", 'cflags = ["-flto=thin"]', 'cflags = ["-flto=full"]')
        self.assertError(self.run_validator(), "итоговые CFLAGS профиля server-v3 не содержат -flto=thin")

    def test_native_profile_policy(self):
        self.edit("profiles/native.toml", 'cflags = ["-march=native", "-mtune=native"]',
                  'cflags = ["-march=native", "-mtune=generic"]')
        rep = self.run_validator()
        self.assertError(rep, "не содержит -mtune=native")

    def test_profile_inheritance_cycle(self):
        self.edit("profiles/server-v3.toml", 'name = "server-v3"', 'name = "server-v3"\ninherits = "native"')
        self.assertError(self.run_validator(), "цикл наследования профилей")

    def test_unknown_flag_group_disabled(self):
        self.edit("base/dash/recipe.toml", 'profile = "server-v3"', 'profile = "server-v3"\nflags_disable = ["pgo"]')
        self.assertError(self.run_validator(), "нет группы 'pgo'")


class ShellTests(ValidatorTestCase):
    def _with_step(self, step: str):
        self.edit("base/dash/recipe.toml", "install = [", f"check = [\n    '{step}',\n]\ninstall = [")
        return self.run_validator()

    def test_bash_double_brackets(self):
        self.assertError(self._with_step('[[ -f x ]] && echo ok'), "башизм '[[ ... ]]'")

    def test_gnu_sed_in_place(self):
        self.assertError(self._with_step("sed -i s/a/b/ file"), "GNU 'sed -i' без аргумента")

    def test_bsd_sed_in_place_is_allowed(self):
        rep = self._with_step("sed -i \"\" -e s/a/b/ file")
        self.assertFalse([e for e in rep.errors if "sed" in e], rep.errors)

    def test_grep_pcre(self):
        self.assertError(self._with_step("grep -P x file"), "'grep -P'")

    def test_gnu_long_option(self):
        self.assertError(self._with_step("rm --force file"), "длинная GNU-опция у 'rm'")

    def test_posix_syntax_error(self):
        self.assertError(self._with_step("if true; then echo x"), "синтаксическая ошибка POSIX sh")

    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck не установлен")
    def test_shellcheck_warning(self):
        # SC2034: переменная присвоена, но не используется (severity=warning).
        self.assertError(self._with_step("unused_var=1"), "shellcheck: warning: unused_var appears unused")


class LayoutTests(ValidatorTestCase):
    def test_name_must_match_directory(self):
        self.write("core/foo/recipe.toml", recipe("bar", group="core"))
        self.assertError(self.run_validator(), "не совпадает с каталогом 'foo'")

    def test_group_must_match_directory(self):
        self.write("core/foo/recipe.toml", recipe("foo", group="desktop"))
        self.assertError(self.run_validator(), "не совпадает с каталогом группы 'core'")

    def test_package_dir_without_recipe(self):
        (self.root / "desktop" / "mesa").mkdir()
        self.assertError(self.run_validator(), "каталог пакета без recipe.toml")

    def test_source_code_forbidden_in_recipe_dir(self):
        self.write("base/dash/main.c", "int main(void){return 0;}\n")
        self.assertError(self.run_validator(), "допускаются только recipe.toml, *.patch и *.config")

    def test_patch_dir_rules(self):
        self.write("patches/dash/0001-fix.patch", "--- a\n+++ b\n")
        self.write("patches/dash/notes.txt", "x\n")
        self.write("patches/ghost/0001.patch", "--- a\n+++ b\n")
        rep = self.run_validator()
        self.assertError(rep, "допускаются только файлы *.patch")
        self.assertTrue(any("ghost" in w for w in rep.warnings))


if __name__ == "__main__":
    unittest.main()
