"""Bitfocus Companion detection.

HARD RULE (Vaughn, 2026-12-23): if Companion already exists on the PC,
USE IT - never install over it, never replace it, never run a second copy.
v0.1 only detects and reports; it never installs or downloads Companion.
"""

import os
import socket
import subprocess

PORTS = (8000, 16622, 16623)  # web UI, Satellite TCP, Satellite WS
_FALLBACK_DIRS = (
    r"C:\Program Files\Companion",
    r"C:\Program Files (x86)\Companion",
)


def _from_registry():
    try:
        import winreg
    except ImportError:
        return None
    roots = (
        (winreg.HKEY_LOCAL_MACHINE,
         r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE,
         r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER,
         r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    )
    for root, base in roots:
        try:
            key = winreg.OpenKey(root, base)
        except OSError:
            continue
        try:
            for i in range(winreg.QueryInfoKey(key)[0]):
                try:
                    sub = winreg.OpenKey(key, winreg.EnumKey(key, i))
                    name = winreg.QueryValueEx(sub, "DisplayName")[0]
                    if name and name.strip().lower().startswith("companion"):
                        version = None
                        location = None
                        try:
                            version = winreg.QueryValueEx(
                                sub, "DisplayVersion")[0]
                        except OSError:
                            pass
                        try:
                            location = winreg.QueryValueEx(
                                sub, "InstallLocation")[0]
                        except OSError:
                            pass
                        return {"version": version, "location": location,
                                "display_name": name}
                except OSError:
                    continue
        finally:
            winreg.CloseKey(key)
    return None


def _running_processes():
    """Image names of running processes (lowercase), via tasklist."""
    names = []
    try:
        out = subprocess.run(
            ["tasklist", "/fo", "csv", "/nh"], capture_output=True,
            text=True, timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        for line in out.stdout.splitlines():
            parts = line.split('","')
            if parts:
                names.append(parts[0].strip(' "').lower())
    except (OSError, subprocess.SubprocessError):
        pass
    return names


def _port_listening(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.35)
    try:
        return sock.connect_ex(("127.0.0.1", port)) == 0
    except OSError:
        return False
    finally:
        sock.close()


def detect():
    """Return a status dict for the Companion panel / preflight."""
    info = {"installed": False, "version": None, "path": None,
            "running": False, "ports": {}, "source": None}
    reg = _from_registry()
    if reg:
        info["installed"] = True
        info["version"] = reg.get("version")
        info["path"] = reg.get("location") or None
        info["source"] = "registry"
    for folder in _FALLBACK_DIRS:
        exe = os.path.join(folder, "Companion.exe")
        if os.path.exists(exe):
            info["installed"] = True
            info["path"] = info["path"] or folder
            info["source"] = info["source"] or "filesystem"
            break
    local = os.environ.get("LOCALAPPDATA", "")
    exe = os.path.join(local, "Programs", "Companion", "Companion.exe")
    if os.path.exists(exe):
        info["installed"] = True
        info["path"] = info["path"] or os.path.dirname(exe)
        info["source"] = info["source"] or "filesystem"
    procs = _running_processes()
    info["running"] = any(p == "companion.exe" for p in procs)
    info["ports"] = {p: _port_listening(p) for p in PORTS}
    return info


def summary(info):
    if info["installed"] and info["running"]:
        return ("Companion %s is installed and RUNNING - the Interrogator "
                "will use this existing copy. (Rule: never install over, "
                "replace, or duplicate an existing Companion.)"
                % (info["version"] or "(version unknown)"))
    if info["installed"]:
        return ("Companion %s is installed (not currently running) - the "
                "Interrogator will use this existing copy."
                % (info["version"] or "(version unknown)"))
    return ("Companion was not found on this PC. v0.1 does not install "
            "anything: the guided download flow arrives in v0.2. You can "
            "install Companion yourself from bitfocus.io in the meantime.")
