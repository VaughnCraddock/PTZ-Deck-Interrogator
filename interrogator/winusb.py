"""Windows HID enumeration and reading via ctypes (stdlib only).

Identify = SetupAPI enumeration + HidD metadata + report lengths from
the preparsed data (HidP_GetCaps head fields). Tier 1 reading = a plain
blocking ReadFile loop on the device handle.

On non-Windows systems everything degrades to an empty list with a note;
the offline (Tier 2) paths still work.
"""

import ctypes
import os
import struct
import threading

IS_WINDOWS = os.name == "nt"

GUID_DEVINTERFACE_HID = "{4d1e55b2-f16f-11cf-88cb-001111000030}"
DIGCF_PRESENT = 0x02
DIGCF_DEVICEINTERFACE = 0x10
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x01
FILE_SHARE_WRITE = 0x02
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = -1

if IS_WINDOWS:
    import ctypes as _ct
    # Handle-returning functions must be declared c_void_p, or ctypes
    # truncates the 64-bit handle to a 32-bit int and every call fails.
    # Handle-taking functions likewise need c_void_p argtypes, or the
    # full 64-bit handle overflows the default c_int conversion.
    _sa = _ct.windll.setupapi
    _k32 = _ct.windll.kernel32
    _hid = _ct.windll.hid
    _sa.SetupDiGetClassDevsW.restype = _ct.c_void_p
    _sa.SetupDiGetClassDevsW.argtypes = [_ct.c_void_p, _ct.c_wchar_p,
                                         _ct.c_void_p, _ct.c_ulong]
    _sa.SetupDiEnumDeviceInterfaces.argtypes = [
        _ct.c_void_p, _ct.c_void_p, _ct.c_void_p, _ct.c_ulong,
        _ct.c_void_p]
    _sa.SetupDiGetDeviceInterfaceDetailW.argtypes = [
        _ct.c_void_p, _ct.c_void_p, _ct.c_void_p, _ct.c_ulong,
        _ct.POINTER(_ct.c_ulong), _ct.c_void_p]
    _sa.SetupDiDestroyDeviceInfoList.argtypes = [_ct.c_void_p]
    _k32.CreateFileW.restype = _ct.c_void_p
    _k32.CreateFileW.argtypes = [_ct.c_wchar_p, _ct.c_ulong, _ct.c_ulong,
                                 _ct.c_void_p, _ct.c_ulong, _ct.c_ulong,
                                 _ct.c_void_p]
    _k32.CloseHandle.argtypes = [_ct.c_void_p]
    _k32.ReadFile.argtypes = [_ct.c_void_p, _ct.c_void_p, _ct.c_ulong,
                              _ct.POINTER(_ct.c_ulong), _ct.c_void_p]
    _k32.CancelIoEx.argtypes = [_ct.c_void_p, _ct.c_void_p]
    _hid.HidD_GetAttributes.argtypes = [_ct.c_void_p, _ct.c_void_p]
    for _fn in ("HidD_GetManufacturerString", "HidD_GetProductString",
                "HidD_GetSerialNumberString"):
        getattr(_hid, _fn).argtypes = [_ct.c_void_p, _ct.c_void_p,
                                       _ct.c_ulong]
    _hid.HidD_GetPreparsedData.argtypes = [
        _ct.c_void_p, _ct.POINTER(_ct.c_void_p)]
    _hid.HidD_FreePreparsedData.argtypes = [_ct.c_void_p]
    _hid.HidP_GetCaps.argtypes = [_ct.c_void_p, _ct.c_void_p]
    _hid.HidP_GetCaps.restype = _ct.c_long
    _INVALID = _ct.c_void_p(-1).value
else:
    _INVALID = -1


def _bad_handle(handle):
    return handle is None or handle == _INVALID or handle == 0


class _Guid(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort),
                ("Data3", ctypes.c_ushort), ("Data4", ctypes.c_ubyte * 8)]


def _guid_from_string(text):
    text = text.strip("{}")
    parts = text.split("-")
    guid = _Guid()
    guid.Data1 = int(parts[0], 16)
    guid.Data2 = int(parts[1], 16)
    guid.Data3 = int(parts[2], 16)
    tail = bytes.fromhex(parts[3] + parts[4])
    for i, b in enumerate(tail):
        guid.Data4[i] = b
    return guid


class _DeviceInterfaceData(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_ulong), ("ClassGuid", _Guid),
                ("Flags", ctypes.c_ulong),
                ("Reserved", ctypes.POINTER(ctypes.c_ulong))]


class _HiddAttributes(ctypes.Structure):
    _fields_ = [("Size", ctypes.c_ulong), ("VendorID", ctypes.c_ushort),
                ("ProductID", ctypes.c_ushort),
                ("VersionNumber", ctypes.c_ushort)]


def _hid_string(fn, handle):
    buf = ctypes.create_unicode_buffer(256)
    if fn(handle, buf, ctypes.sizeof(buf)):
        return buf.value
    return None


def _caps_lengths(handle, hid):
    """(usage_page, usage, in_len, out_len, feature_len) via HidP_GetCaps."""
    preparsed = ctypes.c_void_p()
    if not hid.HidD_GetPreparsedData(handle, ctypes.byref(preparsed)):
        return (None, None, None, None, None)
    try:
        buf = ctypes.create_string_buffer(128)
        status = hid.HidP_GetCaps(preparsed, buf)
        if status < 0:  # HIDP_STATUS_SUCCESS == 0x00110000 (NTSTATUS success)
            return (None, None, None, None, None)
        usage, page, ilen, olen, flen = struct.unpack_from("<HHHHH", buf, 0)
        return (page, usage, ilen, olen, flen)
    finally:
        hid.HidD_FreePreparsedData(preparsed)


def enumerate_hid_devices():
    """All present HID device interfaces with identity + report sizes."""
    if not IS_WINDOWS:
        return [], "HID enumeration needs Windows."
    setupapi = ctypes.windll.setupapi
    hid = ctypes.windll.hid
    kernel32 = ctypes.windll.kernel32
    guid = _guid_from_string(GUID_DEVINTERFACE_HID)
    infoset = setupapi.SetupDiGetClassDevsW(
        ctypes.byref(guid), None, None,
        DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    if _bad_handle(infoset):
        return [], "SetupDiGetClassDevsW failed."
    devices = []
    try:
        idx = 0
        while True:
            ifdata = _DeviceInterfaceData()
            ifdata.cbSize = ctypes.sizeof(ifdata)
            if not setupapi.SetupDiEnumDeviceInterfaces(
                    infoset, None, ctypes.byref(guid), idx,
                    ctypes.byref(ifdata)):
                break
            idx += 1
            needed = ctypes.c_ulong(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(
                infoset, ctypes.byref(ifdata), None, 0,
                ctypes.byref(needed), None)
            detail = ctypes.create_string_buffer(max(needed.value, 8))
            # cbSize: 8 on 64-bit (DWORD + WCHAR + padding), 6 on 32-bit
            ctypes.c_ulong.from_buffer(detail).value = \
                8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
            if not setupapi.SetupDiGetDeviceInterfaceDetailW(
                    infoset, ctypes.byref(ifdata), detail,
                    needed.value, None, None):
                continue
            path = detail[4:].decode("utf-16-le", "replace").split("\x00")[0]
            handle = kernel32.CreateFileW(
                path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None,
                OPEN_EXISTING, 0, None)
            if _bad_handle(handle):
                continue
            try:
                attrs = _HiddAttributes()
                attrs.Size = ctypes.sizeof(attrs)
                if not hid.HidD_GetAttributes(handle, ctypes.byref(attrs)):
                    continue
                page, usage, ilen, olen, flen = _caps_lengths(handle, hid)
                devices.append({
                    "path": path,
                    "vid": attrs.VendorID,
                    "pid": attrs.ProductID,
                    "version": attrs.VersionNumber,
                    "manufacturer": _hid_string(
                        hid.HidD_GetManufacturerString, handle),
                    "product": _hid_string(
                        hid.HidD_GetProductString, handle),
                    "serial": _hid_string(
                        hid.HidD_GetSerialNumberString, handle),
                    "usage_page": page, "usage": usage,
                    "in_len": ilen, "out_len": olen,
                    "feature_len": flen,
                })
            finally:
                kernel32.CloseHandle(handle)
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(infoset)
    return devices, None


class HidReader:
    """Blocking-read listener on one HID device path (Tier 1)."""

    def __init__(self, path, in_len, on_report, on_error=None):
        self.path = path
        self.in_len = max(in_len or 64, 1)
        self.on_report = on_report
        self.on_error = on_error
        self._thread = None
        self._handle = None
        self._stop = threading.Event()

    def start(self):
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.CreateFileW(
            self.path, GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0,
            None)
        if _bad_handle(handle):
            err = ctypes.get_last_error()
            raise OSError(
                "Could not open the device for reading (Windows error "
                "%d). Windows protects some devices (keyboards/mice) "
                "from being opened; a vendor-HID deck interface normally "
                "opens fine." % err)
        self._handle = handle
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        kernel32 = ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(self.in_len)
        read = ctypes.c_ulong(0)
        while not self._stop.is_set():
            ok = kernel32.ReadFile(self._handle, buf, self.in_len,
                                   ctypes.byref(read), None)
            if not ok:
                if not self._stop.is_set() and self.on_error:
                    self.on_error("ReadFile failed (device unplugged?)")
                return
            if read.value:
                self.on_report(bytes(buf.raw[:read.value]))

    def stop(self):
        self._stop.set()
        if self._handle:
            try:
                ctypes.windll.kernel32.CancelIoEx(self._handle, None)
                ctypes.windll.kernel32.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None
        if self._thread:
            self._thread.join(timeout=2)
            self._thread = None
