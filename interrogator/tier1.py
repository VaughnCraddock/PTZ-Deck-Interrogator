"""Tier 1 guided session: direct HID listen + a called-out walk.

The engine is source-agnostic: a live HID reader (winusb.HidReader) or a
replay of recorded reports both feed it. That is what lets the whole
path be exercised end-to-end with any HID device - and with the recorded
N3 reports when no deck is plugged into this PC.

Decode strategy per step:
- Family devices (ACK..OK reports): code at byte 9, state at byte 10.
  A step completes on a press+release pair, or on a rotation report.
- Generic devices: the step completes when a report differs from the
  idle baseline and (ideally) returns to it; the changed-byte signature
  is recorded instead of a family code.
"""

import threading
import time

from .deckproto import parse_in_report
from .winusb import HidReader


class LiveHidSource:
    def __init__(self, path, in_len):
        self._reader = HidReader(path, in_len, self._emit)
        self._cb = None

    def _emit(self, data):
        if self._cb:
            self._cb(data)

    def start(self, callback):
        self._cb = callback
        self._reader.start()

    def stop(self):
        self._reader.stop()


class ReplaySource:
    """Feeds recorded reports with small delays - the self-test path."""

    def __init__(self, reports, delay=0.02):
        self._reports = list(reports)
        self._delay = delay
        self._thread = None
        self._stop = threading.Event()

    def start(self, callback):
        def run():
            for data in self._reports:
                if self._stop.is_set():
                    return
                callback(data)
                self._stop.wait(self._delay)
        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)


class GuidedSession:
    """steps: [{label, hint}]. run() walks them in order."""

    def __init__(self, steps, source, step_timeout=20.0):
        self.steps = steps
        self.source = source
        self.step_timeout = step_timeout
        self._queue = []
        self._pushback = []
        self._lock = threading.Lock()
        self.results = []       # one entry per step, aligned with steps
        self.all_reports = []   # (step_index, raw bytes)
        self.on_event = None    # callback(text) for UI narration

    def _emit(self, text):
        if self.on_event:
            self.on_event(text)

    def _on_report(self, data):
        with self._lock:
            self._queue.append(data)

    def _next_report(self, timeout):
        """Pop one report, waiting up to `timeout` seconds for one to
        arrive. Reports are consumed strictly one at a time so a fast
        source can never make a step swallow the next step's input."""
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                if self._pushback:
                    return self._pushback.pop(0)
                if self._queue:
                    return self._queue.pop(0)
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.01)

    def _unread(self, data):
        with self._lock:
            self._pushback.append(data)

    def run(self):
        self.source.start(self._on_report)
        try:
            for idx, step in enumerate(self.steps):
                self._emit("Step %d of %d: %s - %s" % (
                    idx + 1, len(self.steps), step["label"],
                    step.get("hint", "work the control now")))
                entry = self._run_step(idx, step)
                self.results.append(entry)
                self._emit("  -> %s" % entry["summary"])
        finally:
            self.source.stop()
        return self.results

    def _run_step(self, idx, step):
        collected = []
        deadline = time.monotonic() + self.step_timeout
        pressed_code = None
        while time.monotonic() < deadline:
            data = self._next_report(
                max(0.0, deadline - time.monotonic()))
            if data is None:
                break
            collected.append(data)
            self.all_reports.append((idx, data))
            fam = parse_in_report(data)
            if fam:
                if fam["state"] == 1:
                    pressed_code = fam["code"]
                elif fam["state"] == 0 and pressed_code is not None \
                        and fam["code"] == pressed_code:
                    return self._family_entry(step, collected,
                                              pressed_code,
                                              "press_release")
                elif fam["state"] == 0 and pressed_code is None:
                    # rotation: one report per detent, so swallow the
                    # rest of this burst (same code) until the stream
                    # goes quiet or the code changes.
                    collected = self._collect_burst(idx, fam["code"],
                                                    collected)
                    return self._family_entry(step, collected,
                                              fam["code"], "rotation")
            else:
                # generic device: a nonzero report is the action; give
                # the release a brief chance to arrive, then finish.
                if any(data):
                    extra = self._next_report(0.15)
                    if extra is not None:
                        collected.append(extra)
                        self.all_reports.append((idx, extra))
                    return self._generic_entry(step, collected)
        if collected:
            fam = parse_in_report(collected[0])
            if fam:
                kind = "press_release" if fam["state"] == 1 else "rotation"
                return self._family_entry(step, collected, fam["code"],
                                          kind, partial=True)
            return self._generic_entry(step, collected, partial=True)
        return {"label": step["label"], "code": None, "kind": "no_report",
                "summary": "no report captured (skipped or timed out)",
                "samples": []}

    def _collect_burst(self, idx, code, collected):
        """After a rotation report, gather same-code followers until
        0.35 s of quiet; a different code is pushed back for the
        next step."""
        while True:
            data = self._next_report(0.35)
            if data is None:
                return collected
            fam = parse_in_report(data)
            if fam and fam["code"] == code and fam["state"] == 0:
                collected.append(data)
                self.all_reports.append((idx, data))
            else:
                self._unread(data)
                return collected

    @staticmethod
    def _family_entry(step, collected, code, kind, partial=False):
        states = sorted({parse_in_report(d)["state"] for d in collected
                         if parse_in_report(d)})
        return {
            "label": step["label"], "code": code, "kind": kind,
            "press_state": 1 if 1 in states else None,
            "release_state": 0 if 0 in states else None,
            "states": states,
            "summary": "code 0x%02X (%s%s)" % (
                code, kind, ", partial" if partial else ""),
            "samples": [d.hex() for d in collected[:4]],
        }

    @staticmethod
    def _generic_entry(step, collected, partial=False):
        active = next((d for d in collected if any(d)), collected[0])
        changed = [(i, b) for i, b in enumerate(active) if b != 0]
        return {
            "label": step["label"], "code": None, "kind": "generic",
            "signature": changed,
            "summary": "bytes changed: %s%s" % (
                ", ".join("byte %d = 0x%02X" % (i, b)
                          for i, b in changed) or "none",
                " (partial)" if partial else ""),
            "samples": [d.hex() for d in collected[:4]],
        }
