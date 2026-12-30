"""Сверка файлов и результатов выпуска KKTun Bar без изменения установок."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from html import unescape
import json
from pathlib import Path
import re
import subprocess
import sys

sys.dont_write_bytecode = True
from mac import bundle, digest, manifest, require

REPO = "Kaidstor/kktun-bar"
URL = "https://kkbar.kai-app.ru/"
PAGES = ("index.html", "install.txt", "support/index.html", "privacy/index.html",
         "install.js", "install.css", "theme.css", "icon.png")


def run(*args, data=None):
    return subprocess.check_output(args, input=data, stderr=subprocess.PIPE, timeout=45)


def git(*args):
    return run("git", *args).decode().strip()


def installation(text, tag, label):
    refs = re.findall(r"git checkout --detach refs/tags/([^\s]+)", text)
    require(refs == [tag], f"{label} — ожидался checkout {tag}, найдено {refs}")


def github(tag, sha):
    ref = "refs/tags/" + tag
    remote = git("ls-remote", "--tags", "origin", ref + "^{}").split()
    require(remote == [sha, ref + "^{}"], "Коммит удалённого аннотированного тега не совпал")
    latest = json.loads(run("gh", "release", "view", "--repo", REPO, "--json",
                            "tagName,isDraft,isPrerelease,publishedAt,url"))
    require(latest["tagName"] == tag and latest["publishedAt"] and
            not latest["isDraft"] and not latest["isPrerelease"],
            "Последний опубликованный релиз — " + latest["tagName"])
    return latest["url"]


def tagged_sources(tag, sha):
    require(git("tag", "--list", tag) == tag, f"Нет локального тега {tag}")
    files = ("Packaging/Version.xcconfig", "skills/kktun-bar", "Integration/t3.zsh")
    changes = git("diff", "--name-only", sha, "--", *files)
    require(not changes, f"Отличаются от {tag} — {changes}")
    for doc in ("README.md", "AGENTS.md"):
        installation(git("show", f"{sha}:{doc}"), tag, doc)
    return sha


def check_page(data, name, version, tag, sha):
    text = unescape(data.decode("utf-8-sig"))
    pins = set(re.findall(r"github\.com/Kaidstor/kktun-bar/(?:blob|releases/tag)/([^/\s\"#<]+)", text))
    if name != "privacy/index.html" or pins:
        require(pins == {tag}, f"{name} — ссылки GitHub {sorted(pins)}, нужен {tag}")
    if name not in ("index.html", "install.txt"):
        return
    if name == "index.html":
        require(f"Версия {version}<" in text and f"releases/tag/{tag}" in text,
                "Главная — проверьте заголовок и релиз")
        task = re.search(r'<p id="task">([^<]+)</p>', text)
        require(task and f"KKTun Bar {version} " in task[1] and URL + "install.txt" in task[1],
                "Главная — проверьте копируемое задание")
        block = re.search(r'<code id="commands">(.+?)</code>', text, re.S)
        require(block and block[1].endswith("./install.sh"), "Главная — блок команд установки")
        require(f"npx skills add {REPO} --skill kktun-bar" in text, "Главная — установка навыка")
        text = block[1]
    else:
        require(f"Версия {tag}, коммит {sha}" in text and f"KKTun Bar {version} " in text,
                "install.txt — версия и коммит в заголовке")
    installation(text, tag, name)
    pin = f'''test "$(git rev-parse 'refs/tags/{tag}^{{commit}}')" = "{sha}"'''
    require(f'git clone --no-checkout https://github.com/{REPO}.git "$repo"' in text and pin in text,
            f"{name} — проверьте источник и полный SHA в команде")


def site_files(root, live, version, tag, sha):
    def read(name):
        local = (root / name).read_bytes() if root else None
        if live:
            url = URL + name.removesuffix("index.html")
            data = run("curl", "--silent", "--show-error", "--max-time", "25",
                       "--write-out", "%{http_code}", url)
            body, code = data[:-3], data[-3:]
            require(code == b"200", f"{url} — HTTP {code.decode()}")
            require(body and (local is None or body == local), f"{url} отличается от локального файла")
        else:
            body = local
        if name.endswith((".html", ".txt")):
            check_page(body, name, version, tag, sha)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(read, PAGES))
    return f"{len(PAGES)} файлов, {tag}, {sha[:12]}"


def read_mac(host):
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", host), "Ожидается имя SSH-хоста")
    cmd = ["python3", "-"]
    if host != "local":
        cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host] + cmd
    return json.loads(run(*cmd, data=Path(__file__).with_name("mac.py").read_bytes()))


def store_files(folder, version, build, sha):
    require((folder / "commit").read_text().strip() == sha, "Архив собран с другого коммита")
    archive = folder / f"KKTunBar-{build}.xcarchive"
    app = archive / "Products/Applications/KKTun Bar.app"
    require(bundle(app, "store") == (version, build, "store"), "Версия в архиве отличается")
    pkg = folder / f"KKTunBar-{build}.pkg"
    run("pkgutil", "--check-signature", pkg)
    receipt = folder / f"asc-upload-{build}.json"
    if not receipt.is_file():
        return "Архив и pkg подписаны. Квитанции нет, загрузка не подтверждена."
    record = json.loads(receipt.read_bytes())
    expected = dict(platform="MAC_OS", version=version, build=build, fileName=pkg.name,
                    fileSize=pkg.stat().st_size, sha256=digest(pkg))
    require(all(record.get(k) == v for k, v in expected.items()), "Квитанция не соответствует pkg")
    require(record.get("committed") is True and record.get("uploadId"), "Загрузка не завершена")
    return "Архив, подпись pkg и квитанция совпали. Статус проверки Apple не запрашивался."


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--github", action="store_true", help="сверить удалённый тег и последний Release")
    parser.add_argument("--site", type=Path, help="каталог сайта с index.html")
    parser.add_argument("--live", action="store_true", help="проверить публичный сайт, сравнить с --site")
    parser.add_argument("--mac", action="append", default=[], help="local или SSH-псевдоним, можно повторять")
    parser.add_argument("--store", type=Path, help="каталог архива, pkg и квитанции App Store Connect")
    args = parser.parse_args()
    version, build = run("bash", "-ec", 'source Packaging/version.sh; echo "$release_version $release_build"').decode().split()
    tag = "v" + version
    ref = f"refs/tags/{tag}^{{commit}}" if git("tag", "--list", tag) else "HEAD"
    sha = git("rev-parse", ref)
    print(f"KKTun Bar {version} ({build}), {ref} → {sha}")
    failures = []

    def check(label, fn):
        try:
            value = fn()
            print(f"OK  {label}", value if isinstance(value, str) else "")
            return value
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as err:
            failures.append(label)
            print(f"!!  {label} — {err}")

    for doc in ("README.md", "AGENTS.md"):
        check(doc, lambda: installation(Path(doc).read_text(), tag, doc))

    if args.github or args.live:
        check("Тег, документы и навык", lambda: tagged_sources(tag, sha))
    if args.github:
        check("GitHub", lambda: github(tag, sha))
    if args.site:
        check("Файлы сайта", lambda: site_files(args.site, False, version, tag, sha))
    if args.live:
        check("Публичный сайт", lambda: site_files(args.site, True, version, tag, sha))
    if args.store:
        check("Файлы Mac App Store", lambda: store_files(args.store, version, build, sha))

    expected = manifest(Path("skills/kktun-bar"))
    require("SKILL.md" in expected, "Нет публичного навыка в рабочей папке")
    for host in args.mac:
        report = check(host + " · доступ", lambda: read_mac(host))
        if not report:
            continue
        app = report.get("app", {})

        def verify_panel():
            require((app.get("version"), app.get("build")) == (version, build),
                    report.get("error", str(app)))
            return ("{version} ({build}), {variant}, PID {pid}, фильтр {state}, "
                    "контроль {audit}, источник {source}").format(**app)

        check(host + " · панель", verify_panel)
        for agent in (".agents", ".claude"):
            check(host + " · " + agent, lambda: require(
                report[agent] == expected, "Сверьте весь каталог skills/kktun-bar с исходниками"))
        if report["hook"]:
            check(host + " · t3.zsh", lambda: require(
                report["hook"] == digest(Path("Integration/t3.zsh")), "Файл интеграции отличается"))
        else:
            print(" — ", host, "t3.zsh не установлен")
    print("Отдельно сверьте статус Apple, настройки T3 и поведение интерфейса.")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
