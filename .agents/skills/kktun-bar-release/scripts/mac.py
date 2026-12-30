"""Снимок установленной панели и файлов навыка. Выполняется также через ssh python3 -."""
import hashlib
import json
from pathlib import Path
import plistlib
import subprocess


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def manifest(root):
    return {str(p.relative_to(root)): digest(p) for p in sorted(root.rglob("*"))
            if p.is_file() and not p.name.startswith(".")}


def command(*args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, timeout=12, text=True).strip()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def bundle(app, variant):
    command("codesign", "--verify", "--deep", "--strict", app)
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    require(info["CFBundleIdentifier"] == "ru.kaidstor.kktun-bar", "Другой bundle ID")
    version = info["CFBundleShortVersionString"]
    build = info["CFBundleVersion"]
    service = info.get("FilterService")
    extensions = app / "Contents/Library/SystemExtensions"
    if service:
        ext = extensions / "ru.kaidstor.kktun-bar.filter.systemextension/Contents/Info.plist"
        provider = plistlib.loads(ext.read_bytes())
        require(service.endswith(f".filter.{variant}.v{build}") and
                provider["CFBundleIdentifier"] == "ru.kaidstor.kktun-bar.filter" and
                service == provider["NetworkExtension"]["NEMachServiceName"] and
                version == provider["CFBundleShortVersionString"] and
                build == provider["CFBundleVersion"], "Проверь вариант и версию расширения")
    else:
        require(variant == "local" and not extensions.exists(), "Проверь FilterService")
    return version, build, variant if service else "ad-hoc"


def get_app():
    home = Path.home()
    apps = {p.resolve() for p in (Path("/Applications/KKTun Bar.app"),
            home / "Applications/KKTun Bar.app") if p.is_dir()}
    require(len(apps) == 1, "Нужна одна установленная панель с CLI")
    app = apps.pop()
    version, build, variant = bundle(app, "local")
    cli = home / ".local/bin/kktun-bar"
    binary = app / "Contents/MacOS/KKTunBar"
    require(cli.samefile(binary), "CLI указывает на другую установку")
    status = json.loads(command(cli, "status", "--json"))
    require(status.get("ok") and status.get("ready"), "Панель не готова")
    pid = status["pid"]
    require(Path(command("ps", "-p", str(pid), "-o", "comm=")).samefile(binary),
            "Сокет обслуживает другая панель")

    def request(*args):
        reply = json.loads(command(cli, *args, "--json"))
        require(reply.get("ok") and reply.get("pid") == pid, "Нет подтверждения CLI от того же PID")
        return reply

    request("watch", "list")
    protection = request("protection", "status")["protection"]
    return dict(version=version, build=build, pid=pid, variant=variant,
                state=protection["state"], audit=status["audit"]["enabled"],
                source=status.get("networkSource"))


def probe():
    home = Path.home()
    result = {}
    for agent in (".agents", ".claude"):
        result[agent] = manifest(home / agent / "skills/kktun-bar")
    hook = home / ".config/kktun-bar/t3.zsh"
    result["hook"] = digest(hook) if hook.is_file() else None
    try:
        result["app"] = get_app()
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        # Ответы CLI могут содержать адреса, имена процессов и чатов.
        result["error"] = str(error) if type(error) is ValueError else type(error).__name__
    print(json.dumps(result))


if __name__ == "__main__":
    probe()
