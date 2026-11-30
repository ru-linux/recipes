#!/usr/bin/env python3
"""Валидатор декларативных рецептов ru-linux/recipes.

Проверяет:
  * синтаксис всех *.toml (tomllib, Python >= 3.11);
  * схему профилей profiles/*.toml, наследование профилей и политику флагов
    (server-v3: x86-64-v3 + -O3 + ThinLTO + Clang/LLD; native: -march/-mtune=native);
  * схему рецептов base|core|desktop/<pkg>/recipe.toml;
  * ссылки на форки: рецепты 11 форков обязаны указывать на
    https://github.com/ru-linux/<repo> с закреплённым коммитом, а не на апстрим;
  * отсутствие циклов в графе [dependencies] (build + runtime, с учётом
    provides и подпакетов), печатает топологический порядок сборки;
  * POSIX-совместимость шагов сборки: `sh -n` (dash), shellcheck (если есть)
    и запрет башизмов/GNU-only флагов, не поддерживаемых chimerautils;
  * (--online) существование форков, их апстрим-родителя, ветки и
    принадлежность закреплённого коммита ветке через GitHub REST API.

Код возврата: 0 — ошибок нет, 1 — найдены ошибки, 2 — ошибка запуска.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

# --------------------------------------------------------------------------
#  Константы контракта репозитория
# --------------------------------------------------------------------------

ORG = "ru-linux"
GROUPS = ("base", "core", "desktop")
BUILD_SYSTEMS = ("cmake", "meson", "autotools", "make", "cargo", "custom")
PHASES = ("prepare", "configure", "build", "check", "install")
FLAG_KEYS = ("cflags", "cxxflags", "cppflags", "ldflags", "rustflags")
PROFILE_SCOPES = ("server", "local")
TOOLCHAIN_TOOLS = ("cc", "cxx", "ld", "ar", "nm", "ranlib", "strip", "objcopy")

# 11 системных форков организации и их апстримы (AI/04-org-repositories.md).
FORK_UPSTREAMS: dict[str, str] = {
    "linux": "torvalds/linux",
    "dinit": "davmac314/dinit",
    "dinit-chimera": "chimera-linux/dinit-chimera",
    "turnstile": "chimera-linux/turnstile",
    "chimerautils": "chimera-linux/chimerautils",
    "apk-tools": "alpinelinux/apk-tools",
    "Limine": "Limine-Bootloader/Limine",
    "chwd": "CachyOS/chwd",
    "cachyos-calamares": "CachyOS/cachyos-calamares",
    "chimera-live": "chimera-linux/chimera-live",
    "chimera-install-scripts": "chimera-linux/chimera-install-scripts",
}
FORKS = frozenset(FORK_UPSTREAMS)
ORG_REPOS = FORKS | {"recipes", "builder", "settings"}

# Допустимые ключи таблиц (строгий контракт: опечатка в ключе = ошибка).
PACKAGE_KEYS = {"name", "version", "release", "description", "license", "group", "homepage", "provides"}
SOURCE_URL_KEYS = {"url", "sha256", "mirrors"}
SOURCE_GIT_KEYS = {"git", "branch", "commit", "shallow"}
DEPENDENCY_KEYS = {"build", "runtime"}
BUILD_KEYS = {
    "system", "profile", "toolchain", "options", "flags_disable", "flags",
    "out_of_tree", "prepare_network", "default_variant", *PHASES,
}
VARIANT_KEYS = {
    "description", "profile", "local_build", "package_suffix", "localversion",
    "kconfig", "kconfig_keep", "options", *PHASES,
}
SUBPACKAGE_KEYS = {"description", "files", "variant"}
RECIPE_TOP_KEYS = {"package", "source", "dependencies", "build", "variants", "subpackages"}
PROFILE_TOP_KEYS = {"profile", "toolchains", "flags", "kernel", "paths", "build_systems"}
PROFILE_KEYS = {"name", "inherits", "description", "scope", "target", "march", "mtune",
                "default_toolchain", "flag_order"}
KERNEL_KEYS = {"make_flags", "kcflags", "kconfig"}

# Обязательные свойства профилей (AI/02 §2, AI/03).
PROFILE_POLICY: dict[str, dict[str, Any]] = {
    "server-v3": {
        "scope": "server",
        "cflags": ["-march=x86-64-v3", "-O3", "-flto=thin", "-fno-semantic-interposition",
                   "-fomit-frame-pointer"],
        "ldflags": ["-fuse-ld=lld", "-flto=thin"],
        "toolchain": {"cc": "clang", "cxx": "clang++", "ld": "ld.lld"},
        "kcflags": ["-march=x86-64-v3"],
        "kconfig": ["LTO_CLANG_THIN=y"],
    },
    "native": {
        "scope": "local",
        "cflags": ["-march=native", "-mtune=native", "-O3"],
        "ldflags": ["-fuse-ld=lld"],
        "toolchain": {"cc": "clang", "cxx": "clang++", "ld": "ld.lld"},
        "kcflags": ["-march=native", "-mtune=native"],
        "kconfig": [],
    },
}

RE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]*$")
# Формат версий apk-tools: 1.2.3[a][_suffixN...]
RE_APK_VERSION = re.compile(
    r"^[0-9]+(\.[0-9]+)*[a-z]?(_(alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*$"
)
RE_SHA256 = re.compile(r"^[0-9a-f]{64}$")
RE_COMMIT = re.compile(r"^[0-9a-f]{40}$")
RE_GITHUB = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$")
RE_KCONFIG_ASSIGN = re.compile(r"^[A-Z0-9_]+=.+$")
RE_KCONFIG_SYM = re.compile(r"^[A-Z0-9_]+$")

# Башизмы и GNU-only конструкции, несовместимые с dash + chimerautils.
SHELL_DENYLIST: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\[\[", re.M), "башизм '[[ ... ]]' — используйте POSIX '[ ... ]'"),
    (re.compile(r"(^|[\s;&|(])function\s+\w+", re.M), "башизм 'function name' — используйте 'name() { ... }'"),
    (re.compile(r"(^|[;&|(]\s*|^\s*)source\s", re.M), "башизм 'source' — используйте '.'"),
    (re.compile(r"&>", re.M), "башизм '&>' — используйте '>file 2>&1'"),
    (re.compile(r"<<<", re.M), "башизм here-string '<<<'"),
    (re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*//?[^}]*\}", re.M), "башизм '${var/a/b}' (подстановка по шаблону)"),
    (re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:( +-)?[0-9]", re.M), "башизм '${var:offset}' (подстрока)"),
    (re.compile(r"(^|[\s;&|(])echo\s+-e\b", re.M), "'echo -e' не POSIX — используйте printf"),
    (re.compile(r"\bgrep\b[^\n;&|]*\s-[A-Za-z]*P", re.M), "'grep -P' (PCRE) отсутствует в BSD grep chimerautils"),
    (re.compile(r"\bsed\b[^\n;&|]*\s-i(\s+(?!\s|''|\"\")|$)", re.M),
     "GNU 'sed -i' без аргумента: BSD sed chimerautils требует суффикс ('sed -i \"\"' или 'sed -i.bak')"),
    (re.compile(r"\bfind\b[^\n;&|]*\s-printf\b", re.M), "'find -printf' — GNU-расширение, нет в BSD find"),
]
# Длинные GNU-опции у утилит, которые в ru-linux предоставляет chimerautils.
RE_GNU_LONGOPT = re.compile(
    r"(?:^|[;&|(]\s*|\n\s*)(ls|cp|mv|rm|grep|sed|awk|find|xargs|tar|chmod|chown|ln|mkdir)\b([^\n;&|]*)"
)


# --------------------------------------------------------------------------
#  Диагностика
# --------------------------------------------------------------------------

@dataclass
class Report:
    root: Path
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    info: list[str] = field(default_factory=list)
    # Кэш разобранных TOML: синтаксическая ошибка файла сообщается ровно один раз.
    toml_cache: dict[Path, dict | None] = field(default_factory=dict)

    def _fmt(self, where: Path | str | None, msg: str) -> str:
        if where is None:
            return msg
        if isinstance(where, Path):
            try:
                where = where.relative_to(self.root).as_posix()
            except ValueError:
                where = where.as_posix()
        return f"{where}: {msg}"

    def error(self, where: Path | str | None, msg: str) -> None:
        self.errors.append(self._fmt(where, msg))

    def warn(self, where: Path | str | None, msg: str) -> None:
        self.warnings.append(self._fmt(where, msg))

    def note(self, msg: str) -> None:
        self.info.append(msg)


# --------------------------------------------------------------------------
#  Вспомогательные проверки типов
# --------------------------------------------------------------------------

def is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def check_keys(rep: Report, where: Path, table: str, data: dict, allowed: Iterable[str]) -> None:
    unknown = sorted(set(data) - set(allowed))
    for key in unknown:
        rep.error(where, f"[{table}]: неизвестный ключ '{key}'")


def require_str(rep: Report, where: Path, table: str, data: dict, key: str) -> str | None:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        rep.error(where, f"[{table}].{key}: обязательная непустая строка")
        return None
    return value


def check_str_list(rep: Report, where: Path, label: str, value: Any, *, unique: bool = True) -> list[str]:
    if not is_str_list(value):
        rep.error(where, f"{label}: ожидается массив строк")
        return []
    if unique:
        seen: set[str] = set()
        for item in value:
            if item in seen:
                rep.error(where, f"{label}: дубликат '{item}'")
            seen.add(item)
    for item in value:
        if not item.strip():
            rep.error(where, f"{label}: пустая строка в массиве")
    return list(value)


def load_toml(rep: Report, path: Path) -> dict | None:
    path = path.resolve()
    if path in rep.toml_cache:
        return rep.toml_cache[path]
    data: dict | None = None
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        rep.error(path, f"синтаксическая ошибка TOML: {exc}")
    except OSError as exc:
        rep.error(path, f"не удалось прочитать файл: {exc.strerror}")
    rep.toml_cache[path] = data
    return data


def deep_merge(base: dict, override: dict) -> dict:
    """Таблицы сливаются рекурсивно; массивы и скаляры override заменяют base."""
    result = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value
    return result


# --------------------------------------------------------------------------
#  Профили
# --------------------------------------------------------------------------

@dataclass
class Profile:
    name: str
    path: Path
    raw: dict
    resolved: dict = field(default_factory=dict)

    @property
    def scope(self) -> str:
        return self.resolved.get("profile", {}).get("scope", "")

    @property
    def groups(self) -> set[str]:
        return set(self.resolved.get("flags", {}))

    @property
    def toolchains(self) -> dict:
        return self.resolved.get("toolchains", {})

    def composed(self, key: str, toolchain: str | None = None,
                 disabled: Iterable[str] = (), overrides: dict | None = None) -> list[str]:
        """Итоговый список флагов так, как его соберёт builder."""
        prof = self.resolved
        overrides = overrides or {}
        tc_name = toolchain or prof["profile"].get("default_toolchain", "")
        tc = prof.get("toolchains", {}).get(tc_name, {})
        out: list[str] = []
        if key in ("ldflags", "rustflags"):
            out += tc.get(key, [])
        for group in prof["profile"].get("flag_order", []):
            if group in disabled:
                continue
            gdata = overrides.get(group, prof.get("flags", {}).get(group, {}))
            if key == "cxxflags" and "cxxflags" not in gdata:
                out += gdata.get("cflags", [])
            else:
                out += gdata.get(key, [])
        return out


def load_profiles(rep: Report, root: Path) -> dict[str, Profile]:
    profiles: dict[str, Profile] = {}
    pdir = root / "profiles"
    if not pdir.is_dir():
        rep.error("profiles/", "каталог профилей отсутствует")
        return profiles
    for path in sorted(pdir.glob("*.toml")):
        data = load_toml(rep, path)
        if data is None:
            continue
        meta = data.get("profile")
        if not isinstance(meta, dict):
            rep.error(path, "отсутствует таблица [profile]")
            continue
        name = meta.get("name")
        if name != path.stem:
            rep.error(path, f"[profile].name = {name!r} должно совпадать с именем файла '{path.stem}'")
            continue
        profiles[name] = Profile(name, path, data)

    # Разрешение наследования с обнаружением циклов.
    def resolve(name: str, stack: tuple[str, ...]) -> dict | None:
        prof = profiles[name]
        if prof.resolved:
            return prof.resolved
        if name in stack:
            rep.error(prof.path, f"цикл наследования профилей: {' -> '.join(stack + (name,))}")
            return None
        parent = prof.raw["profile"].get("inherits")
        if parent is None:
            prof.resolved = prof.raw
            return prof.resolved
        if parent not in profiles:
            rep.error(prof.path, f"[profile].inherits ссылается на несуществующий профиль '{parent}'")
            return None
        base = resolve(parent, stack + (name,))
        if base is None:
            return None
        merged = deep_merge(base, prof.raw)
        merged["profile"] = dict(merged["profile"])
        merged["profile"].pop("inherits", None)
        prof.resolved = merged
        return merged

    for name in list(profiles):
        if resolve(name, ()) is None:
            profiles.pop(name, None)

    for prof in profiles.values():
        validate_profile(rep, prof)
    return profiles


def validate_profile(rep: Report, prof: Profile) -> None:
    where, raw, res = prof.path, prof.raw, prof.resolved
    check_keys(rep, where, "<top>", raw, PROFILE_TOP_KEYS)
    check_keys(rep, where, "profile", raw["profile"], PROFILE_KEYS)
    meta = res["profile"]
    for key in ("description", "scope", "target", "march", "mtune", "default_toolchain"):
        require_str(rep, where, "profile", meta, key)
    if meta.get("scope") not in PROFILE_SCOPES:
        rep.error(where, f"[profile].scope должен быть одним из {PROFILE_SCOPES}")
    if not str(meta.get("target", "")).startswith("x86_64-"):
        rep.error(where, "[profile].target: ru-linux поддерживает только x86_64")

    toolchains = res.get("toolchains")
    if not isinstance(toolchains, dict) or not toolchains:
        rep.error(where, "нет ни одного тулчейна в [toolchains.*]")
        toolchains = {}
    for tc_name, tc in toolchains.items():
        label = f"toolchains.{tc_name}"
        if not isinstance(tc, dict):
            rep.error(where, f"[{label}] должна быть таблицей")
            continue
        for tool in TOOLCHAIN_TOOLS:
            require_str(rep, where, label, tc, tool)
        if not isinstance(tc.get("thinlto"), bool):
            rep.error(where, f"[{label}].thinlto: обязательный bool")
        for key in ("ldflags", "rustflags"):
            if key in tc:
                check_str_list(rep, where, f"[{label}].{key}", tc[key])
    if meta.get("default_toolchain") not in toolchains:
        rep.error(where, f"[profile].default_toolchain '{meta.get('default_toolchain')}' не описан в [toolchains]")

    flags = res.get("flags")
    if not isinstance(flags, dict) or not flags:
        rep.error(where, "нет групп флагов [flags.*]")
        flags = {}
    for group, gdata in flags.items():
        if not isinstance(gdata, dict):
            rep.error(where, f"[flags.{group}] должна быть таблицей")
            continue
        check_keys(rep, where, f"flags.{group}", gdata, FLAG_KEYS)
        for key, value in gdata.items():
            check_str_list(rep, where, f"[flags.{group}].{key}", value)
    order = meta.get("flag_order")
    if not is_str_list(order):
        rep.error(where, "[profile].flag_order: ожидается массив имён групп")
    else:
        missing = set(flags) - set(order)
        unknown = set(order) - set(flags)
        if missing:
            rep.error(where, f"[profile].flag_order не содержит группы: {sorted(missing)}")
        if unknown:
            rep.error(where, f"[profile].flag_order ссылается на несуществующие группы: {sorted(unknown)}")

    arch_flags = flags.get("arch", {}).get("cflags", [])
    if f"-march={meta.get('march')}" not in arch_flags:
        rep.error(where, f"[flags.arch].cflags не содержит -march={meta.get('march')} из [profile].march")
    if f"-mtune={meta.get('mtune')}" not in arch_flags:
        rep.error(where, f"[flags.arch].cflags не содержит -mtune={meta.get('mtune')} из [profile].mtune")

    kernel = res.get("kernel")
    if kernel is not None:
        if not isinstance(kernel, dict):
            rep.error(where, "[kernel] должна быть таблицей")
        else:
            check_keys(rep, where, "kernel", kernel, KERNEL_KEYS)
            for key in KERNEL_KEYS:
                check_str_list(rep, where, f"[kernel].{key}", kernel.get(key, []))
            for item in kernel.get("kconfig", []) if is_str_list(kernel.get("kconfig")) else []:
                if not RE_KCONFIG_ASSIGN.match(item):
                    rep.error(where, f"[kernel].kconfig: '{item}' не в формате SYM=значение")

    for key in ("paths", "build_systems"):
        if not isinstance(res.get(key), dict):
            rep.error(where, f"отсутствует таблица [{key}]")
    for bs, bdata in res.get("build_systems", {}).items():
        if bs not in BUILD_SYSTEMS:
            rep.error(where, f"[build_systems.{bs}]: неизвестная система сборки")
        elif not isinstance(bdata, dict) or not is_str_list(bdata.get("options", [])):
            rep.error(where, f"[build_systems.{bs}].options: ожидается массив строк")

    # Политика проекта для известных профилей.
    policy = PROFILE_POLICY.get(prof.name)
    if policy:
        if meta.get("scope") != policy["scope"]:
            rep.error(where, f"политика: scope профиля {prof.name} должен быть '{policy['scope']}'")
        cflags = prof.composed("cflags")
        ldflags = prof.composed("ldflags")
        for flag in policy["cflags"]:
            if flag not in cflags:
                rep.error(where, f"политика: итоговые CFLAGS профиля {prof.name} не содержат {flag}")
        for flag in policy["ldflags"]:
            if flag not in ldflags:
                rep.error(where, f"политика: итоговые LDFLAGS профиля {prof.name} не содержат {flag}")
        tc = toolchains.get(meta.get("default_toolchain"), {})
        for tool, expected in policy["toolchain"].items():
            if tc.get(tool) != expected:
                rep.error(where, f"политика: основной тулчейн {prof.name} должен использовать {tool} = {expected}")
        kern = res.get("kernel", {}) if isinstance(res.get("kernel"), dict) else {}
        for flag in policy["kcflags"]:
            if flag not in kern.get("kcflags", []):
                rep.error(where, f"политика: [kernel].kcflags профиля {prof.name} не содержит {flag}")
        for item in policy["kconfig"]:
            if item not in kern.get("kconfig", []):
                rep.error(where, f"политика: [kernel].kconfig профиля {prof.name} не содержит {item}")


# --------------------------------------------------------------------------
#  Рецепты
# --------------------------------------------------------------------------

@dataclass
class Recipe:
    name: str
    group: str
    path: Path
    data: dict
    provides: list[str] = field(default_factory=list)
    subpackages: list[str] = field(default_factory=list)
    variant_packages: list[str] = field(default_factory=list)
    deps: list[tuple[str, str]] = field(default_factory=list)  # (dep, kind)


def discover_recipes(rep: Report, root: Path) -> list[Path]:
    found: list[Path] = []
    for group in GROUPS:
        gdir = root / group
        if not gdir.is_dir():
            rep.error(f"{group}/", "каталог группы отсутствует")
            continue
        for entry in sorted(gdir.iterdir()):
            if entry.name.startswith("."):
                continue
            if entry.is_file():
                rep.error(entry, "в каталоге группы допускаются только каталоги пакетов")
                continue
            recipe = entry / "recipe.toml"
            if not recipe.is_file():
                rep.error(entry, "каталог пакета без recipe.toml")
                continue
            for item in sorted(entry.rglob("*")):
                if item.is_file() and item.name != "recipe.toml" and item.suffix not in (".patch", ".config"):
                    rep.error(item, "в каталоге пакета допускаются только recipe.toml, *.patch и *.config")
            found.append(recipe)
    return found


def lint_shell(rep: Report, where: Path, label: str, script: str, use_shellcheck: bool) -> None:
    for pattern, message in SHELL_DENYLIST:
        if pattern.search(script):
            rep.error(where, f"{label}: {message}")
    for match in RE_GNU_LONGOPT.finditer(script):
        tool, args = match.group(1), match.group(2)
        if re.search(r"(^|\s)--[a-z]", args):
            rep.error(where, f"{label}: длинная GNU-опция у '{tool}' — в chimerautils используйте короткие POSIX/BSD-флаги")

    shell = shutil.which("dash") or shutil.which("sh")
    if shell is None:
        rep.warn(where, f"{label}: интерпретатор sh не найден, проверка синтаксиса пропущена")
        return
    full = "set -eu\n" + script + "\n"
    proc = subprocess.run([shell, "-n"], input=full, text=True, capture_output=True)
    if proc.returncode != 0:
        rep.error(where, f"{label}: синтаксическая ошибка POSIX sh ({Path(shell).name} -n): {proc.stderr.strip()}")
        return
    if use_shellcheck and shutil.which("shellcheck"):
        proc = subprocess.run(
            ["shellcheck", "--shell=sh", "--severity=warning", "--format=gcc", "-"],
            input="#!/bin/sh\n" + full, text=True, capture_output=True,
        )
        if proc.returncode != 0:
            for line in proc.stdout.strip().splitlines():
                rep.error(where, f"{label}: shellcheck: {line.split(':', 3)[-1].strip()}")


def validate_source(rep: Report, where: Path, name: str, source: Any) -> None:
    if not isinstance(source, dict):
        rep.error(where, "отсутствует таблица [source]")
        return
    has_url, has_git = "url" in source, "git" in source
    if has_url == has_git:
        rep.error(where, "[source]: нужен ровно один тип источника — url+sha256 ИЛИ git+branch+commit")
        return
    upstream = FORK_UPSTREAMS.get(name)
    urls: list[str] = []
    if has_url:
        check_keys(rep, where, "source", source, SOURCE_URL_KEYS)
        url = require_str(rep, where, "source", source, "url")
        if url:
            urls.append(url)
            if not url.startswith("https://"):
                rep.error(where, f"[source].url должен использовать https: {url}")
        sha = source.get("sha256")
        if not isinstance(sha, str) or not RE_SHA256.match(sha):
            rep.error(where, "[source].sha256: ожидается 64 hex-символа в нижнем регистре")
        mirrors = check_str_list(rep, where, "[source].mirrors", source.get("mirrors", []))
        for mirror in mirrors:
            urls.append(mirror)
            if mirror.startswith("http://"):
                rep.warn(where, f"[source].mirrors: незащищённое зеркало {mirror} (целостность только по sha256)")
            elif not mirror.startswith("https://"):
                rep.error(where, f"[source].mirrors: неподдерживаемая схема {mirror}")
        if name in FORKS:
            rep.error(where, f"'{name}' — форк организации: источник обязан быть git = \"https://github.com/{ORG}/{name}\"")
    else:
        check_keys(rep, where, "source", source, SOURCE_GIT_KEYS)
        git = require_str(rep, where, "source", source, "git")
        require_str(rep, where, "source", source, "branch")
        commit = source.get("commit")
        if not isinstance(commit, str) or not RE_COMMIT.match(commit):
            rep.error(where, "[source].commit: обязателен полный SHA-1 коммита (40 hex) для воспроизводимости")
        if "shallow" in source and not isinstance(source["shallow"], bool):
            rep.error(where, "[source].shallow: ожидается bool")
        if git:
            urls.append(git)
            match = RE_GITHUB.match(git)
            if name in FORKS:
                expected = f"https://github.com/{ORG}/{name}"
                if git != expected:
                    rep.error(where, f"форк '{name}' обязан ссылаться на {expected}, а не на {git}")
            elif match and match.group(1) == ORG:
                if match.group(2) not in ORG_REPOS:
                    rep.error(where, f"[source].git: репозитория {ORG}/{match.group(2)} нет в реестре организации")
            elif not git.startswith("https://"):
                rep.error(where, f"[source].git должен использовать https: {git}")
            if match is None and git.startswith("https://github.com/"):
                rep.error(where, f"[source].git: ожидается https://github.com/<owner>/<repo> без .git и '/' в конце: {git}")
    if upstream:
        for url in urls:
            if upstream.lower() in url.lower():
                rep.error(where, f"ссылка на апстрим {upstream} вместо форка {ORG}/{name}: {url}")


def validate_steps(rep: Report, where: Path, table: str, data: dict, use_shellcheck: bool) -> None:
    for phase in PHASES:
        if phase not in data:
            continue
        steps = check_str_list(rep, where, f"[{table}].{phase}", data[phase], unique=False)
        for idx, step in enumerate(steps):
            lint_shell(rep, where, f"[{table}].{phase}[{idx}]", step, use_shellcheck)


def validate_flag_overrides(rep: Report, where: Path, prof: Profile, overrides: Any) -> dict:
    if overrides is None:
        return {}
    if not isinstance(overrides, dict):
        rep.error(where, "[build.flags]: ожидается таблица групп флагов")
        return {}
    for group, gdata in overrides.items():
        if group not in prof.groups:
            rep.error(where, f"[build.flags.{group}]: в профиле {prof.name} нет такой группы")
            continue
        if not isinstance(gdata, dict):
            rep.error(where, f"[build.flags.{group}] должна быть таблицей")
            continue
        check_keys(rep, where, f"build.flags.{group}", gdata, FLAG_KEYS)
        for key, value in gdata.items():
            check_str_list(rep, where, f"[build.flags.{group}].{key}", value)
    return overrides


def validate_recipe(rep: Report, path: Path, profiles: dict[str, Profile], use_shellcheck: bool) -> Recipe | None:
    data = load_toml(rep, path)
    if data is None:
        return None
    pkg_dir, group = path.parent.name, path.parent.parent.name
    check_keys(rep, path, "<top>", data, RECIPE_TOP_KEYS)

    package = data.get("package")
    if not isinstance(package, dict):
        rep.error(path, "отсутствует таблица [package]")
        return None
    check_keys(rep, path, "package", package, PACKAGE_KEYS)
    name = require_str(rep, path, "package", package, "name") or pkg_dir
    if not RE_NAME.match(name):
        rep.error(path, f"[package].name '{name}' содержит недопустимые символы")
    if name != pkg_dir:
        rep.error(path, f"[package].name '{name}' не совпадает с каталогом '{pkg_dir}'")
    version = require_str(rep, path, "package", package, "version")
    if version and not RE_APK_VERSION.match(version):
        rep.error(path, f"[package].version '{version}' не соответствует формату версий apk (например 1.2.3, 7.4_rc5, 0.23.0_git20261128)")
    release = package.get("release")
    if not isinstance(release, int) or isinstance(release, bool) or release < 1:
        rep.error(path, "[package].release: ожидается целое число >= 1")
    require_str(rep, path, "package", package, "description")
    require_str(rep, path, "package", package, "license")
    if package.get("group") != group:
        rep.error(path, f"[package].group = {package.get('group')!r} не совпадает с каталогом группы '{group}'")
    homepage = package.get("homepage")
    if homepage is not None and (not isinstance(homepage, str) or not re.match(r"^https?://", homepage)):
        rep.error(path, "[package].homepage: ожидается http(s) URL")
    provides = check_str_list(rep, path, "[package].provides", package.get("provides", []))

    validate_source(rep, path, name, data.get("source"))

    recipe = Recipe(name=name, group=group, path=path, data=data, provides=provides)

    deps = data.get("dependencies")
    if not isinstance(deps, dict):
        rep.error(path, "отсутствует таблица [dependencies]")
        deps = {}
    check_keys(rep, path, "dependencies", deps, DEPENDENCY_KEYS)
    for kind in ("build", "runtime"):
        if kind not in deps:
            rep.error(path, f"[dependencies].{kind}: обязательный массив (может быть пустым)")
            continue
        for dep in check_str_list(rep, path, f"[dependencies].{kind}", deps[kind]):
            if dep == name:
                rep.error(path, f"[dependencies].{kind}: пакет зависит сам от себя")
            recipe.deps.append((dep, kind))

    build = data.get("build")
    if not isinstance(build, dict):
        rep.error(path, "отсутствует таблица [build]")
        return recipe
    check_keys(rep, path, "build", build, BUILD_KEYS)
    system = build.get("system")
    if system not in BUILD_SYSTEMS:
        rep.error(path, f"[build].system '{system}' — допустимо: {', '.join(BUILD_SYSTEMS)}")
    prof_name = build.get("profile")
    prof = profiles.get(prof_name) if isinstance(prof_name, str) else None
    if prof is None:
        rep.error(path, f"[build].profile '{prof_name}' не найден в profiles/")
    variants = data.get("variants")
    if variants is not None and not isinstance(variants, dict):
        rep.error(path, "[variants] должна быть таблицей вариантов")
        variants = None

    if prof is not None:
        if prof.scope == "local" and not variants:
            rep.error(path, f"профиль '{prof.name}' (scope=local) нельзя использовать для серверной сборки пакета")
        toolchain = build.get("toolchain", prof.resolved["profile"].get("default_toolchain"))
        if toolchain not in prof.toolchains:
            rep.error(path, f"[build].toolchain '{toolchain}' не описан в профиле {prof.name}")
        disabled = check_str_list(rep, path, "[build].flags_disable", build.get("flags_disable", []))
        for group_name in disabled:
            if group_name not in prof.groups:
                rep.error(path, f"[build].flags_disable: в профиле {prof.name} нет группы '{group_name}'")
        overrides = validate_flag_overrides(rep, path, prof, build.get("flags"))
        tc = prof.toolchains.get(toolchain, {})
        if tc and not tc.get("thinlto", False) and "lto" not in disabled:
            rep.error(path, f"тулчейн '{toolchain}' не поддерживает ThinLTO: добавьте \"lto\" в [build].flags_disable")
        # Сохраняем итоговые флаги для отчёта.
        recipe.data["_composed"] = {
            key: prof.composed(key, toolchain, disabled, overrides) for key in ("cppflags", "cflags", "ldflags")
        }

    check_str_list(rep, path, "[build].options", build.get("options", []), unique=False)
    for key in ("out_of_tree", "prepare_network"):
        if key in build and not isinstance(build[key], bool):
            rep.error(path, f"[build].{key}: ожидается bool")
    if system in ("meson", "cmake", "cargo") and "out_of_tree" in build:
        rep.warn(path, f"[build].out_of_tree игнорируется для {system} (сборка всегда вне дерева исходников)")
    validate_steps(rep, path, "build", build, use_shellcheck)

    # Варианты сборки.
    variant_names: set[str] = set()
    if variants:
        default = build.get("default_variant")
        if default not in variants:
            rep.error(path, f"[build].default_variant '{default}' должен ссылаться на один из [variants.*]")
        for vname, vdata in variants.items():
            label = f"variants.{vname}"
            variant_names.add(vname)
            if not isinstance(vdata, dict):
                rep.error(path, f"[{label}] должна быть таблицей")
                continue
            check_keys(rep, path, label, vdata, VARIANT_KEYS)
            require_str(rep, path, label, vdata, "description")
            vprof = profiles.get(vdata.get("profile"))
            if vprof is None:
                rep.error(path, f"[{label}].profile '{vdata.get('profile')}' не найден в profiles/")
            local = vdata.get("local_build")
            if not isinstance(local, bool):
                rep.error(path, f"[{label}].local_build: обязательный bool")
            elif vprof is not None:
                if vprof.scope == "local" and not local:
                    rep.error(path, f"[{label}]: профиль '{vprof.name}' (scope=local) допустим только при local_build = true")
                if vprof.scope == "server" and local:
                    rep.warn(path, f"[{label}]: local_build = true с серверным профилем '{vprof.name}'")
            suffix = vdata.get("package_suffix", "")
            if not isinstance(suffix, str):
                rep.error(path, f"[{label}].package_suffix: ожидается строка")
            elif suffix:
                recipe.variant_packages.append(name + suffix)
            if "localversion" in vdata and not isinstance(vdata["localversion"], str):
                rep.error(path, f"[{label}].localversion: ожидается строка")
            for item in check_str_list(rep, path, f"[{label}].kconfig", vdata.get("kconfig", [])):
                if not RE_KCONFIG_ASSIGN.match(item):
                    rep.error(path, f"[{label}].kconfig: '{item}' не в формате SYM=значение")
            for item in check_str_list(rep, path, f"[{label}].kconfig_keep", vdata.get("kconfig_keep", [])):
                if not RE_KCONFIG_SYM.match(item):
                    rep.error(path, f"[{label}].kconfig_keep: '{item}' не является именем символа Kconfig")
            check_str_list(rep, path, f"[{label}].options", vdata.get("options", []), unique=False)
            validate_steps(rep, path, label, vdata, use_shellcheck)
    elif "default_variant" in build:
        rep.error(path, "[build].default_variant задан, но таблиц [variants.*] нет")

    if system == "custom":
        for phase in ("build", "install"):
            common = bool(build.get(phase))
            per_variant = bool(variants) and all(
                isinstance(v, dict) and v.get(phase) for v in variants.values()
            )
            if not (common or per_variant):
                rep.error(path, f"system = \"custom\" требует шаги [build].{phase}")

    # Подпакеты.
    subpackages = data.get("subpackages")
    if subpackages is not None:
        if not isinstance(subpackages, dict):
            rep.error(path, "[subpackages] должна быть таблицей")
        else:
            for sname, sdata in subpackages.items():
                label = f"subpackages.{sname}"
                if not RE_NAME.match(sname):
                    rep.error(path, f"[{label}]: недопустимое имя подпакета")
                if not isinstance(sdata, dict):
                    rep.error(path, f"[{label}] должна быть таблицей")
                    continue
                check_keys(rep, path, label, sdata, SUBPACKAGE_KEYS)
                require_str(rep, path, label, sdata, "description")
                for item in check_str_list(rep, path, f"[{label}].files", sdata.get("files")):
                    if item.startswith("/") or ".." in Path(item).parts:
                        rep.error(path, f"[{label}].files: '{item}' — путь должен быть относительным к $DESTDIR")
                if "variant" in sdata and sdata["variant"] not in variant_names:
                    rep.error(path, f"[{label}].variant '{sdata['variant']}' не описан в [variants]")
                recipe.subpackages.append(sname)

    apply_recipe_policy(rep, recipe)
    return recipe


def apply_recipe_policy(rep: Report, recipe: Recipe) -> None:
    """Пакетно-специфичные правила из AI/03 §4."""
    build = recipe.data.get("build", {}) if isinstance(recipe.data.get("build"), dict) else {}
    options = build.get("options", []) if is_str_list(build.get("options", [])) else []
    if recipe.name == "mimalloc":
        if "-DMI_OVERRIDE=ON" not in options:
            rep.error(recipe.path, "политика: mimalloc обязан собираться с -DMI_OVERRIDE=ON (глобальный перехват через /etc/ld.so.preload)")
        if any(opt.startswith("-DMI_OVERRIDE=") and opt != "-DMI_OVERRIDE=ON" for opt in options):
            rep.error(recipe.path, "политика: противоречивое значение -DMI_OVERRIDE")
    if recipe.name == "linux":
        variants = recipe.data.get("variants") or {}
        generic, native = variants.get("generic"), variants.get("native")
        if not isinstance(generic, dict) or generic.get("local_build") is not False:
            rep.error(recipe.path, "политика: ядро обязано иметь вариант 'generic' с local_build = false (базовое ядро для ISO)")
        if not isinstance(native, dict) or native.get("profile") != "native" or native.get("local_build") is not True:
            rep.error(recipe.path, "политика: ядро обязано иметь вариант 'native' с profile = \"native\" и local_build = true")
        elif not any("localmodconfig" in step for step in native.get("configure", [])):
            rep.error(recipe.path, "политика: вариант 'native' обязан выполнять make localmodconfig")


# --------------------------------------------------------------------------
#  Граф зависимостей
# --------------------------------------------------------------------------

def build_graph(rep: Report, recipes: list[Recipe]) -> tuple[dict[str, set[str]], dict[tuple[str, str], str], dict[str, set[str]]]:
    provider: dict[str, str] = {}

    def register(alias: str, owner: Recipe, what: str) -> None:
        prev = provider.get(alias)
        if prev is not None and prev != owner.name:
            rep.error(owner.path, f"{what} '{alias}' уже предоставляется пакетом '{prev}'")
            return
        provider[alias] = owner.name

    for r in recipes:
        register(r.name, r, "имя пакета")
    for r in recipes:
        for alias in r.provides:
            register(alias, r, "provides")
        for alias in r.subpackages:
            register(alias, r, "подпакет")
        for alias in r.variant_packages:
            register(alias, r, "пакет варианта")

    graph: dict[str, set[str]] = {r.name: set() for r in recipes}
    kinds: dict[tuple[str, str], str] = {}
    unresolved: dict[str, set[str]] = {}
    for r in recipes:
        for dep, kind in r.deps:
            owner = provider.get(dep)
            if owner is None:
                unresolved.setdefault(dep, set()).add(r.name)
                continue
            graph[r.name].add(owner)
            key = (r.name, owner)
            kinds[key] = kind if key not in kinds or kinds[key] == kind else "build+runtime"
            if owner == r.name and dep != r.name:
                rep.error(r.path, f"[dependencies].{kind}: '{dep}' предоставляется этим же рецептом (самозависимость)")
    return graph, kinds, unresolved


def find_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Tarjan SCC (итеративно); для каждой сильно связной компоненты возвращает явный цикл."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    sccs: list[list[str]] = []
    counter = 0
    for start in sorted(graph):
        if start in index:
            continue
        work: list[tuple[str, Iterable[str]]] = [(start, iter(sorted(graph[start])))]
        index[start] = low[start] = counter
        counter += 1
        stack.append(start)
        on_stack.add(start)
        while work:
            node, children = work[-1]
            advanced = False
            for child in children:
                if child not in index:
                    index[child] = low[child] = counter
                    counter += 1
                    stack.append(child)
                    on_stack.add(child)
                    work.append((child, iter(sorted(graph[child]))))
                    advanced = True
                    break
                if child in on_stack:
                    low[node] = min(low[node], index[child])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                comp: list[str] = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    comp.append(member)
                    if member == node:
                        break
                if len(comp) > 1 or node in graph[node]:
                    sccs.append(sorted(comp))

    cycles: list[list[str]] = []
    for comp in sccs:
        members = set(comp)
        start = comp[0]
        # BFS внутри компоненты до возврата в start — кратчайший цикл через start.
        prev: dict[str, str] = {}
        queue = [start]
        found = None
        while queue and found is None:
            node = queue.pop(0)
            for child in sorted(graph[node]):
                if child not in members:
                    continue
                if child == start:
                    found = node
                    break
                if child not in prev:
                    prev[child] = node
                    queue.append(child)
        path = [start]
        if found is not None and found != start:
            chain = [found]
            while chain[-1] in prev and chain[-1] != start:
                chain.append(prev[chain[-1]])
            path = list(reversed(chain))
            if path[0] != start:
                path.insert(0, start)
        cycles.append(path + [start])
    return cycles


def topo_order(graph: dict[str, set[str]]) -> list[str]:
    indeg = {n: 0 for n in graph}
    rdeps: dict[str, set[str]] = {n: set() for n in graph}
    for node, children in graph.items():
        for child in children:
            if child != node:
                indeg[node] += 1
                rdeps[child].add(node)
    ready = sorted(n for n, d in indeg.items() if d == 0)
    order: list[str] = []
    while ready:
        node = ready.pop(0)
        order.append(node)
        for parent in sorted(rdeps[node]):
            indeg[parent] -= 1
            if indeg[parent] == 0:
                ready.append(parent)
                ready.sort()
    return order


# --------------------------------------------------------------------------
#  Каталог patches/
# --------------------------------------------------------------------------

def check_patches(rep: Report, root: Path, names: set[str]) -> None:
    pdir = root / "patches"
    if not pdir.is_dir():
        rep.error("patches/", "каталог патчей отсутствует")
        return
    for entry in sorted(pdir.iterdir()):
        if entry.name.startswith("."):
            continue
        if not entry.is_dir():
            rep.error(entry, "в patches/ допускаются только каталоги patches/<pkg>/")
            continue
        if entry.name not in names:
            rep.warn(entry, f"патчи для пакета '{entry.name}', у которого нет рецепта")
        for item in sorted(entry.rglob("*")):
            if item.is_file() and item.suffix != ".patch":
                rep.error(item, "в patches/<pkg>/ допускаются только файлы *.patch")


# --------------------------------------------------------------------------
#  Онлайн-проверка форков (GitHub REST API)
# --------------------------------------------------------------------------

def github_get(api_path: str) -> tuple[int, Any]:
    req = urllib.request.Request(
        f"https://api.github.com/{api_path}",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "ru-linux-validate-recipes"},
    )
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as exc:
        return exc.code, None


def check_online(rep: Report, recipes: list[Recipe]) -> None:
    for r in recipes:
        source = r.data.get("source", {})
        git = source.get("git") if isinstance(source, dict) else None
        match = RE_GITHUB.match(git) if isinstance(git, str) else None
        if not match:
            continue
        owner, repo = match.groups()
        branch, commit = source.get("branch"), source.get("commit")
        try:
            status, info = github_get(f"repos/{owner}/{repo}")
            if status != 200:
                rep.error(r.path, f"online: репозиторий {owner}/{repo} недоступен (HTTP {status})")
                continue
            if r.name in FORKS:
                parent = (info.get("parent") or {}).get("full_name", "")
                if not info.get("fork"):
                    rep.error(r.path, f"online: {owner}/{repo} не является форком")
                elif parent.lower() != FORK_UPSTREAMS[r.name].lower():
                    rep.error(r.path, f"online: {owner}/{repo} — форк '{parent}', ожидался '{FORK_UPSTREAMS[r.name]}'")
            status, _ = github_get(f"repos/{owner}/{repo}/branches/{branch}")
            if status != 200:
                rep.error(r.path, f"online: ветка '{branch}' не найдена в {owner}/{repo} (HTTP {status})")
                continue
            status, cmp = github_get(f"repos/{owner}/{repo}/compare/{commit}...{branch}")
            if status != 200:
                rep.error(r.path, f"online: коммит {commit} не найден в {owner}/{repo} (HTTP {status})")
            elif cmp.get("status") not in ("identical", "ahead"):
                rep.error(r.path, f"online: коммит {commit} не принадлежит ветке '{branch}' (status={cmp.get('status')})")
            else:
                behind = cmp.get("ahead_by", 0)
                rep.note(f"online: {owner}/{repo}@{branch}: коммит {commit[:12]} найден, ветка впереди на {behind} коммит(ов)")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            rep.error(r.path, f"online: сетевая ошибка при обращении к GitHub API: {exc}")


# --------------------------------------------------------------------------
#  Точка входа
# --------------------------------------------------------------------------

def check_all_toml_syntax(rep: Report, root: Path) -> int:
    count = 0
    for path in sorted(root.rglob("*.toml")):
        if any(part.startswith(".") for part in path.relative_to(root).parts):
            continue
        count += 1
        load_toml(rep, path)
    return count


def run(root: Path, *, strict: bool, online: bool, use_shellcheck: bool, print_order: bool) -> Report:
    rep = Report(root=root)
    total = check_all_toml_syntax(rep, root)
    rep.note(f"TOML-синтаксис: проверено файлов: {total}, ошибок: {len(rep.errors)}")

    profiles = load_profiles(rep, root)
    rep.note(f"профили: {', '.join(sorted(profiles)) or '—'}")

    recipes: list[Recipe] = []
    for path in discover_recipes(rep, root):
        recipe = validate_recipe(rep, path, profiles, use_shellcheck)
        if recipe is not None:
            recipes.append(recipe)
    rep.note(f"рецепты: {len(recipes)} ({', '.join(f'{r.group}/{r.name}' for r in recipes)})")

    forks = [r for r in recipes if r.name in FORKS]
    rep.note(f"форки ru-linux в рецептах: {len(forks)} ({', '.join(r.name for r in forks)})")

    graph, kinds, unresolved = build_graph(rep, recipes)
    cycles = find_cycles(graph)
    for cycle in cycles:
        edges = [f"{a} -[{kinds.get((a, b), '?')}]-> " for a, b in zip(cycle, cycle[1:])]
        rep.error(None, f"циклическая зависимость: {''.join(edges)}{cycle[-1]}")
    edge_count = sum(len(v) for v in graph.values())
    rep.note(f"граф зависимостей: узлов {len(graph)}, внутренних рёбер {edge_count}, циклов {len(cycles)}")
    if unresolved:
        for dep in sorted(unresolved):
            msg = f"зависимость '{dep}' пока не имеет рецепта (нужна: {', '.join(sorted(unresolved[dep]))})"
            (rep.error if strict else rep.warn)(None, msg)
    if not cycles and print_order:
        rep.note("порядок сборки: " + " -> ".join(topo_order(graph)))

    check_patches(rep, root, {r.name for r in recipes})
    if online:
        check_online(rep, recipes)
    return rep


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Валидатор рецептов ru-linux/recipes")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent,
                        help="корень репозитория recipes (по умолчанию — родитель tools/)")
    parser.add_argument("--strict", action="store_true",
                        help="считать ошибкой зависимости без рецепта")
    parser.add_argument("--online", action="store_true",
                        help="проверить форки, ветки и коммиты через GitHub API (GITHUB_TOKEN/GH_TOKEN опционально)")
    parser.add_argument("--no-shellcheck", action="store_true", help="не запускать shellcheck")
    parser.add_argument("--print-order", action="store_true", help="напечатать топологический порядок сборки")
    parser.add_argument("-q", "--quiet", action="store_true", help="печатать только ошибки и предупреждения")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    if not (root / "profiles").is_dir() and not any((root / g).is_dir() for g in GROUPS):
        print(f"ошибка: {root} не похож на корень ru-linux/recipes", file=sys.stderr)
        return 2

    rep = run(root, strict=args.strict, online=args.online,
              use_shellcheck=not args.no_shellcheck, print_order=args.print_order)
    if not args.quiet:
        for line in rep.info:
            print(f"[info] {line}")
    for line in rep.warnings:
        print(f"[warn] {line}")
    for line in rep.errors:
        print(f"[ERROR] {line}")
    print(f"Итог: ошибок {len(rep.errors)}, предупреждений {len(rep.warnings)}")
    return 1 if rep.errors else 0


if __name__ == "__main__":
    sys.exit(main())
