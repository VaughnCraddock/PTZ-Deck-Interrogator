"""USBPcap detection and (start/stop) capture control.

v0.1 never installs USBPcap. If it is already present, a capture can be
started and stopped; decoding the result is the Tier 2 tab's job. The
capture file holds the whole root hub's traffic (that is how USB capture
works) - the privacy filter is applied at decode/package time, where only
the chosen deck's packets are kept.
"""

import os
import signal
import subprocess

CMD_PATHS = (
    r"C:\Program Files\USBPcap\USBPcapCMD.exe",
    r"C:\Program Files (x86)\USBPcap\USBPcapCMD.exe",
)
DRIVER_PATH = r"C:\Windows\System32\drivers\USBPcap.sys"


def _registry_version():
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
                    if name and "usbpcap" in name.lower():
                        return winreg.QueryValueEx(
                            sub, "DisplayVersion")[0]
                except OSError:
                    continue
        finally:
            winreg.CloseKey(key)
    return None


def detect():
    cmd = next((p for p in CMD_PATHS if os.path.exists(p)), None)
    return {
        "installed": bool(cmd) or os.path.exists(DRIVER_PATH),
        "version": _registry_version(),
        "cmd_path": cmd,
        "driver_present": os.path.exists(DRIVER_PATH),
    }


def list_hubs():
    """Probe \\\\.\\USBPcap1..4. Returns [(name, state)] where state is
    'present', 'present-admin-needed', or 'absent'."""
    import ctypes
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateFileW.restype = ctypes.c_void_p
    invalid = ctypes.c_void_p(-1).value
    hubs = []
    for n in range(1, 5):
        name = "\\\\.\\USBPcap%d" % n
        handle = kernel32.CreateFileW(
            name, 0x80000000 | 0x40000000,  # GENERIC_READ | GENERIC_WRITE
            3,  # FILE_SHARE_READ | FILE_SHARE_WRITE
            None, 3, 0, None)  # OPEN_EXISTING
        if handle is not None and handle != invalid and handle != 0:
            kernel32.CloseHandle(handle)
            hubs.append((name, "present"))
        else:
            err = ctypes.get_last_error()
            if err == 5:  # ERROR_ACCESS_DENIED - there, but needs admin
                hubs.append((name, "present-admin-needed"))
            elif err != 2:  # not ERROR_FILE_NOT_FOUND
                hubs.append((name, "unknown-error-%d" % err))
    return hubs


class Capture:
    """One USBPcapCMD capture process."""

    def __init__(self, hub, outfile):
        info = detect()
        if not info["cmd_path"]:
            raise RuntimeError("USBPcapCMD.exe not found - USBPcap is "
                               "not installed. v0.1 does not install it.")
        self.hub = hub
        self.outfile = outfile
        self.proc = subprocess.Popen(
            [info["cmd_path"], "-d", hub, "-A", "--inject-descriptors",
             "-o", outfile],
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))

    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def stop(self):
        if not self.running():
            return
        try:
            self.proc.send_signal(signal.CTRL_C_EVENT)
            self.proc.wait(timeout=5)
        except (OSError, subprocess.SubprocessError):
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.SubprocessError:
                self.proc.kill()
