"""Preflight conflict checks - READ-ONLY in v0.1.

Implements the design's preflight list (INTERROGATOR-DESIGN.md) as far as
read-only inspection allows. Nothing here changes the PC: no installs, no
process kills, no settings touched. Every check returns green / yellow /
red with a plain-language remedy.
"""

import ctypes
import os
import platform
import shutil
import subprocess

from . import companion as companion_mod
from . import usbpcap as usbpcap_mod

GREEN, YELLOW, RED, INFO = "green", "yellow", "red", "info"

VENDOR_TOKENS = ("mirabox", "streamdock", "stream dock", "vsdcraft",
                 "v-sd", "ajazz", "elgato")
CAPTURE_PROCS = ("wireshark.exe", "tshark.exe", "dumpcap.exe",
                 "usbpcapcmd.exe", "usblyzer.exe")
FILTER_TOOL_NAMES = ("usblyzer", "device monitoring studio",
                     "hhd software", "usb monitor", "bus hound")


def _check(cid, title, status, detail, remedy=""):
    return {"id": cid, "title": title, "status": status,
            "detail": detail, "remedy": remedy}


def _processes():
    names = []
    try:
        out = subprocess.run(
            ["tasklist", "/fo", "csv", "/nh"], capture_output=True,
            text=True, timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        for line in out.stdout.splitlines():
            parts = line.split('","')
            if parts:
                names.append(parts[0].strip(' "'))
    except (OSError, subprocess.SubprocessError):
        pass
    return names


def _installed_names():
    names = []
    try:
        import winreg
    except ImportError:
        return names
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
                    if name:
                        names.append(name)
                except OSError:
                    continue
        finally:
            winreg.CloseKey(key)
    return names


def _pending_reboot():
    reasons = []
    try:
        import winreg
    except ImportError:
        return reasons
    probes = (
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based "
         r"Servicing\RebootPending", "Windows component servicing"),
        (r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate"
         r"\Auto Update\RebootRequired", "Windows Update"),
    )
    for path, label in probes:
        try:
            winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path).Close()
            reasons.append(label)
        except OSError:
            pass
    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager")
        val = winreg.QueryValueEx(key, "PendingFileRenameOperations")[0]
        if val:
            reasons.append("pending file rename operations")
        key.Close()
    except OSError:
        pass
    return reasons


def _system_restore_ok():
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore")
        try:
            disabled = winreg.QueryValueEx(key, "DisableSR")[0]
        except OSError:
            disabled = 0
        key.Close()
        return disabled == 0
    except (ImportError, OSError):
        return None


def _device_install_policy():
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall"
            r"\Restrictions")
        values = []
        for i in range(winreg.QueryInfoKey(key)[1]):
            name, _val, _t = winreg.EnumValue(key, i)
            values.append(name)
        key.Close()
        return values
    except (ImportError, OSError):
        return []


def run_preflight():
    checks = []
    is_windows = os.name == "nt"

    # --- machine basics -------------------------------------------------
    if is_windows:
        is64 = platform.machine().endswith("64")
        checks.append(_check(
            "os", "Windows version and architecture",
            GREEN if is64 else RED,
            "%s, %s" % (platform.platform(), platform.machine()),
            "" if is64 else "The Interrogator needs 64-bit Windows 10/11."))
        try:
            admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            admin = False
        checks.append(_check(
            "admin", "Administrator rights", GREEN if admin else YELLOW,
            "Running as administrator." if admin else
            "Not running as administrator. Fine for preflight and Tier 1 "
            "listening; v0.2's USBPcap install will need admin.",
            "" if admin else "Right-click the app and Run as "
                             "administrator when a step asks for it."))
        reasons = _pending_reboot()
        checks.append(_check(
            "reboot", "No reboot pending", YELLOW if reasons else GREEN,
            ("A reboot is pending (%s). Driver installs on top of a "
             "pending reboot are flaky." % ", ".join(reasons)) if reasons
            else "No pending reboot detected.",
            "Restart the PC before any install step." if reasons else ""))
        drive = os.environ.get("SystemDrive", "C:") + "\\"
        free = shutil.disk_usage(drive).free
        free_gb = free / (1024 ** 3)
        status = GREEN if free_gb >= 6 else (YELLOW if free_gb >= 2
                                             else RED)
        checks.append(_check(
            "disk", "Free disk space", status,
            "%.1f GB free on %s. A long USB capture can pass 1.5 GB."
            % (free_gb, drive),
            "" if status == GREEN else
            "Free up space before a long capture session."))
        sr = _system_restore_ok()
        checks.append(_check(
            "restore", "System Restore safety net",
            GREEN if sr else (INFO if sr is None else YELLOW),
            "System Restore appears enabled." if sr else
            "System Restore state could not be confirmed." if sr is None
            else "System Restore appears disabled.",
            "" if sr else "v0.2 offers a restore point before installs; "
                           "consider enabling System Restore."))
        policy = _device_install_policy()
        checks.append(_check(
            "policy", "Driver-install policy", YELLOW if policy else GREEN,
            ("Device-install restriction policy present (%s). A managed "
             "PC may refuse the USBPcap driver."
             % ", ".join(policy)) if policy else
            "No device-install restriction policy found (read-only "
            "check).",
            "If a driver install is refused, stop - do not fight "
            "policy." if policy else ""))
    else:
        checks.append(_check(
            "os", "Windows version and architecture", INFO,
            "Not running on Windows (%s); the full preflight targets "
            "Windows." % platform.platform()))

    procs = _processes()
    procs_lower = [p.lower() for p in procs]
    installed = _installed_names()
    installed_lower = [n.lower() for n in installed]

    # --- vendor deck software ------------------------------------------
    running_vendor = [p for p in procs
                      if any(tok in p.lower() for tok in VENDOR_TOKENS)]
    checks.append(_check(
        "vendor", "Deck vendor software not running",
        RED if running_vendor else GREEN,
        ("Running: %s. Vendor software claims the deck exclusively and "
         "will fight Companion and the capture."
         % ", ".join(sorted(set(running_vendor)))) if running_vendor
        else "No Mirabox / VSD / Ajazz / Elgato software is running.",
        "Close it completely (including the system tray), then "
        "re-check." if running_vendor else ""))

    # --- Companion -------------------------------------------------------
    comp = companion_mod.detect()
    if comp["installed"] and comp["running"]:
        cstatus, cdetail = GREEN, (
            "Companion %s installed and running - it will be used as-is "
            "(never installed over or duplicated)."
            % (comp["version"] or ""))
    elif comp["installed"]:
        cstatus, cdetail = GREEN, (
            "Companion %s installed, not running - it will be used "
            "as-is." % (comp["version"] or ""))
    else:
        cstatus, cdetail = YELLOW, (
            "Companion not found. Sessions need a known-good host; the "
            "download flow arrives in v0.2.")
    checks.append(_check("companion", "Bitfocus Companion", cstatus,
                         cdetail,
                         "" if comp["installed"] else
                         "Install Companion from bitfocus.io yourself, "
                         "or wait for v0.2."))
    held = [p for p, on in comp["ports"].items() if on]
    checks.append(_check(
        "companion-ports", "Companion ports 8000 / 16622 / 16623",
        INFO if held else GREEN,
        ("Listening: %s." % ", ".join(str(p) for p in held)) if held
        else "None of the Companion ports are in use.",
        ""))

    # --- USBPcap ---------------------------------------------------------
    cap = usbpcap_mod.detect()
    if cap["installed"]:
        checks.append(_check(
            "usbpcap", "USBPcap", GREEN,
            "USBPcap %s is already installed - it will be used as-is "
            "(never downgraded or overwritten)."
            % (cap["version"] or "(version unknown)"),
            ""))
    else:
        checks.append(_check(
            "usbpcap", "USBPcap", YELLOW,
            "USBPcap is not installed. Tier 2 bus capture needs it; the "
            "install flow arrives in v0.2.",
            "Nothing to do in v0.1 - Tier 1 listening works without it."))

    # --- competing captures and filter tools -----------------------------
    running_cap = [p for p in procs if p.lower() in CAPTURE_PROCS]
    checks.append(_check(
        "capture-procs", "No competing capture running",
        YELLOW if running_cap else GREEN,
        ("Running: %s. Two captures on one root hub fight each other."
         % ", ".join(sorted(set(running_cap)))) if running_cap
        else "No Wireshark / tshark / USBPcap capture is running.",
        "Stop the other capture before starting ours."
        if running_cap else ""))
    filters = [n for n in installed
               if any(tok in n.lower() for tok in FILTER_TOOL_NAMES)]
    checks.append(_check(
        "filter-tools", "Other USB filter/analyzer tools",
        YELLOW if filters else GREEN,
        ("Installed: %s. Stacked USB filter drivers can misbehave "
         "together." % ", ".join(filters)) if filters
        else "No competing USB analyzer tools found.",
        "Be aware before any v0.2 driver install." if filters else ""))

    # --- Wireshark (informational) ---------------------------------------
    has_ws = any("wireshark" in n for n in installed_lower)
    checks.append(_check(
        "wireshark", "Wireshark present", INFO,
        "Wireshark is installed (handy for a human look at captures; "
        "the Interrogator parses captures itself)." if has_ws else
        "Wireshark not installed - not required; the Interrogator "
        "parses captures itself.", ""))

    return checks


def overall(checks):
    statuses = {c["status"] for c in checks}
    if RED in statuses:
        return RED
    if YELLOW in statuses:
        return YELLOW
    return GREEN


def format_report(checks):
    lines = ["PREFLIGHT - read-only in v0.1: this app has changed "
             "nothing on this PC."]
    for c in checks:
        lines.append("[%-6s] %s - %s" % (c["status"].upper(), c["title"],
                                         c["detail"]))
        if c["remedy"]:
            lines.append("         Remedy: %s" % c["remedy"])
    lines.append("Overall: %s" % overall(checks).upper())
    return "\n".join(lines)
