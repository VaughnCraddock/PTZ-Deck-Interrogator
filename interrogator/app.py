"""PTZ Deck Interrogator GUI (tkinter).

Tabs follow the design's session flow: Preflight -> Identify ->
Companion -> Capture (USBPcap) -> Guided Session (Tier 1) ->
Decode Capture (Tier 2) -> Package -> Teardown.

v0.1 changes nothing on the PC: preflight is report-only, nothing is
installed, and the banner says so.
"""

import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import APP_NAME, __version__
from . import companion as companion_mod
from . import preflight as preflight_mod
from . import usbpcap as usbpcap_mod
from .decode import decode_capture
from .manifest import ChangeManifest
from .package import N3_LABELS, write_package
from .tier1 import GuidedSession, LiveHidSource
from .winusb import enumerate_hid_devices

STATUS_COLORS = {"green": "#1a7f37", "yellow": "#b58900",
                 "red": "#c0392b", "info": "#555555"}

DEFAULT_STEPS = "\n".join([
    "1A", "2A", "3A", "1B", "2B", "3B", "1C", "2C", "3C",
    "K1 turn left", "K1 turn right", "K1 push",
    "K2 turn left", "K2 turn right", "K2 push",
    "K3 turn left", "K3 turn right", "K3 push",
])


class InterrogatorApp:
    def __init__(self, root):
        self.root = root
        root.title("%s v%s" % (APP_NAME, __version__))
        root.geometry("980x680")
        self.work_q = queue.Queue()
        self.devices = []
        self.last_decode = None
        self.capture = None
        self.manifest = ChangeManifest()

        header = ttk.Frame(root)
        header.pack(fill="x", padx=10, pady=(10, 2))
        ttk.Label(header, text="%s  v%s" % (APP_NAME, __version__),
                  font=("Segoe UI", 15, "bold")).pack(side="left")
        ttk.Label(
            root,
            text="v0.1 is read-only: this app changes nothing on this "
                 "PC. Preflight reports only - nothing is installed.",
            foreground="#1a7f37").pack(anchor="w", padx=12)

        self.tabs = ttk.Notebook(root)
        self.tabs.pack(fill="both", expand=True, padx=10, pady=8)
        self._tab_preflight()
        self._tab_identify()
        self._tab_companion()
        self._tab_capture()
        self._tab_tier1()
        self._tab_tier2()
        self._tab_teardown()
        self.root.after(100, self._pump)

    # ------------------------------------------------------------ helpers
    def _pump(self):
        try:
            while True:
                fn = self.work_q.get_nowait()
                fn()
        except queue.Empty:
            pass
        self.root.after(100, self._pump)

    def _run_async(self, work, done):
        def runner():
            try:
                result = work()
            except Exception as exc:  # surface, never swallow
                result = exc
            self.work_q.put(lambda: done(result))
        threading.Thread(target=runner, daemon=True).start()

    @staticmethod
    def _text(parent, height=12):
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True, padx=8, pady=6)
        txt = tk.Text(frame, height=height, wrap="word",
                      font=("Consolas", 10))
        scroll = ttk.Scrollbar(frame, orient="vertical",
                               command=txt.yview)
        txt.configure(yscrollcommand=scroll.set)
        txt.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        return txt

    # ----------------------------------------------------------- preflight
    def _tab_preflight(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="1. Preflight")
        ttk.Label(
            tab,
            text="Conflict checks, read-only. A red item stops a "
                 "session until it is resolved; this app never kills "
                 "a process or removes software on its own - it asks.",
            wraplength=900).pack(anchor="w", padx=10, pady=8)
        ttk.Button(tab, text="Run preflight",
                   command=self._do_preflight).pack(anchor="w", padx=10)
        self.preflight_text = self._text(tab, height=26)

    def _do_preflight(self):
        self.preflight_text.delete("1.0", "end")
        self.preflight_text.insert("end", "Running checks...\n")

        def work():
            return preflight_mod.run_preflight()

        def done(checks):
            if isinstance(checks, Exception):
                self.preflight_text.insert("end", "Failed: %s" % checks)
                return
            self.preflight_text.delete("1.0", "end")
            for c in checks:
                tag = c["status"]
                self.preflight_text.insert(
                    "end", "[%-6s] %s\n" % (tag.upper(), c["title"]),
                    tag)
                self.preflight_text.insert("end", "    %s\n" % c["detail"])
                if c["remedy"]:
                    self.preflight_text.insert(
                        "end", "    Remedy: %s\n" % c["remedy"])
            self.preflight_text.insert(
                "end", "\nOverall: %s\n" % preflight_mod.overall(checks)
                .upper())
            for status, color in STATUS_COLORS.items():
                self.preflight_text.tag_configure(status,
                                                  foreground=color)
        self._run_async(work, done)

    # ------------------------------------------------------------ identify
    def _tab_identify(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="2. Identify")
        ttk.Button(tab, text="Enumerate HID devices",
                   command=self._do_identify).pack(anchor="w", padx=10,
                                                   pady=8)
        cols = ("vidpid", "product", "serial", "in", "out", "page")
        self.dev_tree = ttk.Treeview(tab, columns=cols,
                                     show="headings", height=12)
        for col, title, width in (
                ("vidpid", "VID:PID", 110), ("product", "Product", 300),
                ("serial", "Serial", 160), ("in", "IN bytes", 80),
                ("out", "OUT bytes", 80), ("page", "Usage page", 90)):
            self.dev_tree.heading(col, text=title)
            self.dev_tree.column(col, width=width)
        self.dev_tree.pack(fill="x", padx=10)
        self.dev_tree.bind("<<TreeviewSelect>>", self._device_selected)
        self.dev_detail = self._text(tab, height=10)

    def _do_identify(self):
        def work():
            return enumerate_hid_devices()

        def done(result):
            if isinstance(result, Exception):
                messagebox.showerror("Identify", str(result))
                return
            devices, err = result
            self.devices = devices
            for item in self.dev_tree.get_children():
                self.dev_tree.delete(item)
            for i, d in enumerate(devices):
                self.dev_tree.insert(
                    "", "end", iid=str(i),
                    values=("%04X:%04X" % (d["vid"], d["pid"]),
                            d["product"] or "?",
                            d["serial"] or "-",
                            d["in_len"], d["out_len"],
                            "0x%04X" % (d["usage_page"] or 0)))
            self.dev_detail.delete("1.0", "end")
            self.dev_detail.insert(
                "end", "%d HID device interface(s). Select one for "
                       "details.%s" % (len(devices),
                                        (" " + err) if err else ""))
        self._run_async(work, done)

    def _device_selected(self, _event):
        sel = self.dev_tree.selection()
        if not sel:
            return
        d = self.devices[int(sel[0])]
        self.dev_detail.delete("1.0", "end")
        for key in ("vid", "pid", "manufacturer", "product", "serial",
                    "version", "usage_page", "usage", "in_len",
                    "out_len", "feature_len", "path"):
            value = d.get(key)
            if key in ("vid", "pid", "usage_page", "usage") \
                    and isinstance(value, int):
                value = "0x%04X (%d)" % (value, value)
            self.dev_detail.insert("end", "%-12s %s\n" % (key, value))

    def selected_device(self):
        sel = self.dev_tree.selection()
        return self.devices[int(sel[0])] if sel else None

    # ----------------------------------------------------------- companion
    def _tab_companion(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="3. Companion")
        ttk.Label(
            tab,
            text="Rule: if Companion already exists on this PC, the "
                 "Interrogator uses it - never installs over it, never "
                 "replaces it, never runs a second copy.",
            wraplength=900).pack(anchor="w", padx=10, pady=8)
        ttk.Button(tab, text="Detect Companion",
                   command=self._do_companion).pack(anchor="w", padx=10)
        self.companion_text = self._text(tab, height=14)

    def _do_companion(self):
        def work():
            return companion_mod.detect()

        def done(info):
            self.companion_text.delete("1.0", "end")
            if isinstance(info, Exception):
                self.companion_text.insert("end", "Failed: %s" % info)
                return
            self.companion_text.insert(
                "end", companion_mod.summary(info) + "\n\n")
            for key in ("installed", "version", "path", "running",
                        "source"):
                self.companion_text.insert(
                    "end", "%-10s %s\n" % (key, info.get(key)))
            self.companion_text.insert("end", "ports:\n")
            for port, on in info["ports"].items():
                self.companion_text.insert(
                    "end", "  %d: %s\n" % (port,
                                           "listening" if on else "free"))
        self._run_async(work, done)

    # ------------------------------------------------------------- capture
    def _tab_capture(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="4. Capture (USBPcap)")
        self.capture_status = ttk.Label(tab, text="USBPcap: not checked")
        self.capture_status.pack(anchor="w", padx=10, pady=(8, 2))
        ttk.Button(tab, text="Check USBPcap",
                   command=self._do_usbpcap_check).pack(anchor="w",
                                                        padx=10)
        row = ttk.Frame(tab)
        row.pack(anchor="w", padx=10, pady=6)
        ttk.Label(row, text="Root hub:").pack(side="left")
        self.hub_var = tk.StringVar(value="\\\\.\\USBPcap1")
        ttk.Combobox(row, textvariable=self.hub_var, width=18,
                     values=["\\\\.\\USBPcap%d" % n
                             for n in range(1, 5)]).pack(side="left",
                                                          padx=6)
        ttk.Label(row, text="Output file:").pack(side="left")
        self.capfile_var = tk.StringVar(
            value=os.path.join(os.path.expanduser("~"), "Downloads",
                               "interrogator-capture.pcap"))
        ttk.Entry(row, textvariable=self.capfile_var,
                  width=52).pack(side="left", padx=6)
        row2 = ttk.Frame(tab)
        row2.pack(anchor="w", padx=10)
        ttk.Button(row2, text="Start capture",
                   command=self._capture_start).pack(side="left")
        ttk.Button(row2, text="Stop capture",
                   command=self._capture_stop).pack(side="left", padx=6)
        ttk.Label(
            tab,
            text="A capture sees every device on the root hub. The "
                 "Interrogator filters to your deck at decode time and "
                 "the package keeps only the deck's traffic. v0.1 "
                 "never installs USBPcap - if it is missing, that "
                 "arrives in v0.2.",
            wraplength=900).pack(anchor="w", padx=10, pady=8)
        self.capture_log = self._text(tab, height=10)

    def _caplog(self, text):
        self.capture_log.insert("end", text + "\n")
        self.capture_log.see("end")

    def _do_usbpcap_check(self):
        def work():
            info = usbpcap_mod.detect()
            hubs = usbpcap_mod.list_hubs() if info["installed"] else []
            return info, hubs

        def done(result):
            if isinstance(result, Exception):
                self.capture_status.config(text="USBPcap check failed: "
                                           "%s" % result)
                return
            info, hubs = result
            if info["installed"]:
                self.capture_status.config(
                    text="USBPcap %s installed (%s). Hubs: %s" % (
                        info["version"] or "?", info["cmd_path"],
                        ", ".join("%s=%s" % h for h in hubs) or "none"))
            else:
                self.capture_status.config(
                    text="USBPcap is NOT installed. v0.1 does not "
                         "install it (that flow arrives in v0.2). "
                         "Tier 1 listening works without it.")
        self._run_async(work, done)

    def _capture_start(self):
        try:
            self.capture = usbpcap_mod.Capture(self.hub_var.get(),
                                               self.capfile_var.get())
            self._caplog("Capture started on %s -> %s" % (
                self.hub_var.get(), self.capfile_var.get()))
        except Exception as exc:
            messagebox.showerror("Capture", str(exc))

    def _capture_stop(self):
        if self.capture:
            self.capture.stop()
            self._caplog("Capture stopped. File: %s" %
                         self.capfile_var.get())
            self.capture = None

    # -------------------------------------------------------------- tier 1
    def _tab_tier1(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="5. Guided Session (Tier 1)")
        ttk.Label(
            tab,
            text="Pick the deck on the Identify tab first. List one "
                 "control per line below; the session calls them in "
                 "order while you work the deck. No admin needed.",
            wraplength=900).pack(anchor="w", padx=10, pady=8)
        self.steps_text = self._text(tab, height=9)
        self.steps_text.insert("1.0", DEFAULT_STEPS)
        ttk.Button(tab, text="Start guided session",
                   command=self._session_start).pack(anchor="w", padx=10)
        self.session_log = self._text(tab, height=14)

    def _slog(self, text):
        self.session_log.insert("end", text + "\n")
        self.session_log.see("end")

    def _session_start(self):
        device = self.selected_device()
        if not device:
            messagebox.showinfo(
                "Guided Session",
                "Select the deck on the Identify tab first.")
            return
        labels = [ln.strip() for ln in
                  self.steps_text.get("1.0", "end").splitlines()
                  if ln.strip()]
        steps = [{"label": ln, "hint": "work the control now"}
                 for ln in labels]
        self.session_log.delete("1.0", "end")

        def work():
            source = LiveHidSource(device["path"],
                                   device["in_len"] or 512)
            session = GuidedSession(steps, source, step_timeout=30.0)
            session.on_event = lambda text: self.work_q.put(
                lambda: self._slog(text))
            session.run()
            return session.results

        def done(results):
            if isinstance(results, Exception):
                self._slog("Session failed: %s" % results)
                return
            self._slog("Session complete.")
            for r in results:
                self._slog("  %-14s %s" % (r["label"], r["summary"]))
            self.session_results = results
        self._run_async(work, done)

    # -------------------------------------------------------------- tier 2
    def _tab_tier2(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="6. Decode + Package (Tier 2)")
        row = ttk.Frame(tab)
        row.pack(anchor="w", padx=10, pady=8)
        ttk.Label(row, text="Capture file:").pack(side="left")
        self.decode_var = tk.StringVar()
        ttk.Entry(row, textvariable=self.decode_var,
                  width=56).pack(side="left", padx=6)
        ttk.Button(row, text="Browse...",
                   command=self._decode_browse).pack(side="left")
        ttk.Button(row, text="Decode",
                   command=self._decode_start).pack(side="left", padx=6)
        self.n3labels_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            tab, text="Apply the verified N3 label set when the device "
                      "is the bench N3 (VID 0x5548 / PID 0x1001)",
            variable=self.n3labels_var).pack(anchor="w", padx=10)
        ttk.Button(tab, text="Generate support package...",
                   command=self._package_start).pack(anchor="w", padx=10,
                                                     pady=4)
        self.decode_text = self._text(tab, height=22)

    def _decode_browse(self):
        path = filedialog.askopenfilename(
            title="Choose a USBPcap capture",
            filetypes=[("Captures", "*.pcapng *.pcap"), ("All", "*.*")])
        if path:
            self.decode_var.set(path)

    def _decode_start(self):
        path = self.decode_var.get()
        if not path or not os.path.exists(path):
            messagebox.showinfo("Decode", "Choose an existing capture "
                                          "file first.")
            return
        self.decode_text.delete("1.0", "end")
        self.decode_text.insert("end", "Decoding %s ...\n" % path)

        def work():
            return decode_capture(path)

        def done(res):
            if isinstance(res, Exception):
                self.decode_text.insert("end", "Decode failed: %s" % res)
                return
            self.last_decode = res
            out = self.decode_text
            ident = res.identity
            out.insert("end", "Device: %s %s VID %s PID %s serial %s\n"
                       % (ident.get("manufacturer") or "",
                          ident.get("product") or "",
                          ident.get("vid"), ident.get("pid"),
                          ident.get("serial")))
            out.insert("end", "\nInit recipe:\n")
            for s in res.init_recipe:
                out.insert("end", "  +%.3f s %-16s %s\n" % (
                    s["t_offset"], s["step"],
                    s.get("detail") or
                    ("key %s, %s bytes" % (s.get("key"),
                                           s.get("jpeg_length"))
                     if s["command"] == "BAT" else "")))
            if res.keep_alive:
                out.insert("end", "Keep-alive: %s median %s s\n" % (
                    res.keep_alive["command"],
                    res.keep_alive["median_s"]))
            out.insert("end", "\nCommand histogram: %s\n"
                       % dict(res.histogram))
            out.insert("end", "\nImages: %s\n" % [
                (im["key"], im["declared_length"], im["dims"])
                for im in res.images])
            out.insert("end", "\nInput map:\n")
            labels = N3_LABELS if (
                self.n3labels_var.get() and ident.get("vid") == 0x5548
                and ident.get("pid") == 0x1001) else {}
            for e in res.input_map:
                out.insert("end", "  0x%02X %-14s %-24s states %s x%d\n"
                           % (e["code"], labels.get(e["code"], ""),
                              e["kind"], e["states"], e["count"]))
            for obs in res.observations:
                out.insert("end", "Note: %s\n" % obs)
        self._run_async(work, done)

    def _package_start(self):
        if not self.last_decode:
            messagebox.showinfo("Package", "Decode a capture first.")
            return
        folder = filedialog.askdirectory(
            title="Choose where the package folder goes")
        if not folder:
            return
        target = os.path.join(folder, "deck-support-package")
        labels = N3_LABELS if (
            self.n3labels_var.get()
            and self.last_decode.identity.get("vid") == 0x5548
            and self.last_decode.identity.get("pid") == 0x1001) else None

        def work():
            return write_package(self.last_decode, target, labels=labels)

        def done(result):
            if isinstance(result, Exception):
                messagebox.showerror("Package", str(result))
                return
            folder_out, zippath = result
            messagebox.showinfo(
                "Package",
                "Package written:\n%s\n\nZip: %s" % (folder_out, zippath))
        self._run_async(work, done)

    # ------------------------------------------------------------ teardown
    def _tab_teardown(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="7. Teardown")
        ttk.Label(
            tab,
            text="Every change this app makes is logged in the change "
                 "manifest, and teardown reverses exactly that list. "
                 "v0.1 makes no changes, so the honest report is:",
            wraplength=900).pack(anchor="w", padx=10, pady=8)
        ttk.Button(tab, text="Verify teardown state",
                   command=self._do_teardown).pack(anchor="w", padx=10)
        self.teardown_text = self._text(tab, height=12)

    def _do_teardown(self):
        self.manifest = ChangeManifest()
        self.teardown_text.delete("1.0", "end")
        self.teardown_text.insert("end",
                                  self.manifest.teardown_report() + "\n")
        self.teardown_text.insert(
            "end", "\nManifest file: %s (%d entries)\n" % (
                self.manifest.path, len(self.manifest.entries())))


def run_gui():
    root = tk.Tk()
    InterrogatorApp(root)
    root.mainloop()
