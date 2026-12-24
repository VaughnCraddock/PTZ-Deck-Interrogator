"""Headless modes: self-test and one-shot decode.

--selftest runs the whole verification chain and writes a report:
preflight, HID enumeration, Tier 2 decode of the N3 captures with a
line-by-line diff against the verified ground truth, a Tier 1 replay
session over capture 3's recorded reports, and package generation.
"""

import os
import sys
import time

from . import __version__
from .decode import decode_capture
from .manifest import ChangeManifest
from .package import N3_LABELS, write_package
from .preflight import format_report, run_preflight
from .tier1 import GuidedSession, ReplaySource

# Verified on the bench 2026-12-22 (BENCH-DEVKIT.md): code -> (label, kind)
GROUND_TRUTH_N3 = {
    0x01: ("1A", "press_release"), 0x02: ("2A", "press_release"),
    0x03: ("3A", "press_release"), 0x04: ("1B", "press_release"),
    0x05: ("2B", "press_release"), 0x06: ("3B", "press_release"),
    0x25: ("1C", "press_release"), 0x30: ("2C", "press_release"),
    0x31: ("3C", "press_release"),
    0x50: ("K1 turn left", "rotation"), 0x51: ("K1 turn right", "rotation"),
    0x35: ("K1 push", "press_release"),
    0x90: ("K2 turn left", "rotation"), 0x91: ("K2 turn right", "rotation"),
    0x33: ("K2 push", "press_release"),
    0x60: ("K3 turn left", "rotation"), 0x61: ("K3 turn right", "rotation"),
    0x34: ("K3 push", "press_release"),
}

# Capture 3 was performed in this called order (methodology Deck Check).
PERFORMED_ORDER = [
    "1A", "2A", "3A", "1B", "2B", "3B", "1C", "2C", "3C",
    "K1 turn left", "K1 turn right", "K1 push",
    "K2 turn left", "K2 turn right", "K2 push",
    "K3 turn left", "K3 turn right", "K3 push",
]

EXPECTED_RECIPE_HEADLINE = ["DIS", "CLE", "LBLIG", "LIG", "CLE",
                            "BAT", "BAT", "BAT", "BAT", "BAT", "BAT"]


class Report:
    def __init__(self):
        self.lines = []
        self.failures = 0

    def add(self, text=""):
        self.lines.append(text)
        print(text, flush=True)

    def gate(self, name, ok, detail=""):
        self.add("[%s] %s%s" % ("PASS" if ok else "FAIL", name,
                                (" - " + detail) if detail else ""))
        if not ok:
            self.failures += 1


def diff_input_map(rep, entries, source_name):
    """entries: iterable of {code, kind}. Diff vs the verified N3 map."""
    got = {e["code"]: e["kind"] for e in entries if e.get("code") is not None}
    rep.add("Input map diff (%s) vs verified N3 ground truth:" % source_name)
    all_ok = True
    for code in sorted(set(GROUND_TRUTH_N3) | set(got)):
        want = GROUND_TRUTH_N3.get(code)
        have = got.get(code)
        if want is None:
            rep.add("  0x%02X: EXTRA (decoder produced a code that was "
                    "not performed)" % code)
            all_ok = False
        elif have is None:
            rep.add("  0x%02X %-13s: MISSING" % (code, want[0]))
            all_ok = False
        else:
            want_kind = want[1]
            kind_ok = (have == want_kind) or \
                (want_kind == "rotation" and
                 have == "rotation_or_release_only")
            rep.add("  0x%02X %-13s: %s (kind %s vs %s)" % (
                code, want[0], "MATCH" if kind_ok else "KIND MISMATCH",
                have, want_kind))
            all_ok = all_ok and kind_ok
    rep.gate("input map (%s): %d/%d controls" % (
        source_name, sum(1 for c in got if c in GROUND_TRUTH_N3),
        len(GROUND_TRUTH_N3)), all_ok)
    return all_ok


def run_selftest(outdir, capture3=None, capture4=None):
    rep = Report()
    os.makedirs(outdir, exist_ok=True)
    rep.add("PTZ Deck Interrogator %s - self-test" % __version__)
    rep.add("=" * 60)

    rep.add("")
    rep.add("--- Preflight (read-only) ---")
    checks = run_preflight()
    rep.add(format_report(checks))

    rep.add("")
    rep.add("--- Identify: HID enumeration ---")
    from .winusb import enumerate_hid_devices
    try:
        devices, err = enumerate_hid_devices()
    except Exception as exc:  # a broken enumeration must not sink the run
        devices, err = [], "exception: %s" % exc
    if err:
        rep.add("Enumeration note: %s" % err)
    rep.add("%d HID device interface(s) found." % len(devices))
    for d in devices:
        rep.add("  %04X:%04X %-28s serial=%s in=%s out=%s page=0x%04X" % (
            d["vid"], d["pid"], (d["product"] or "?")[:28],
            d["serial"] or "-", d["in_len"], d["out_len"],
            d["usage_page"] or 0))
    rep.gate("HID enumeration runs", err is None)

    res4 = res3 = None
    if capture4:
        rep.add("")
        rep.add("--- Tier 2 decode: capture 4 (connect/init) ---")
        t0 = time.time()
        res4 = decode_capture(capture4)
        rep.add("decoded in %.1f s" % (time.time() - t0))
        ident = res4.identity
        rep.gate("identity VID/PID",
                 ident["vid"] == 0x5548 and ident["pid"] == 0x1001,
                 "got %s:%s" % (ident["vid"], ident["pid"]))
        rep.gate("identity serial", ident["serial"] == "81D0DA780942",
                 "got %r" % ident["serial"])
        headline = [s["command"] for s in res4.init_recipe]
        rep.gate("init recipe headline",
                 headline == EXPECTED_RECIPE_HEADLINE,
                 "got %s" % (headline,))
        for s in res4.init_recipe:
            rep.add("    +%.6f s  %-16s %s %s" % (
                s["t_offset"], s["step"], s["command"],
                s.get("detail") or
                ("key %s len %s" % (s.get("key"), s.get("jpeg_length"))
                 if s["command"] == "BAT" else "")))
        ka = res4.keep_alive or {}
        rep.gate("keep-alive ~8 s",
                 ka.get("median_s") is not None
                 and 7.5 <= ka["median_s"] <= 8.5,
                 "median %s s over %s CONNECTs" % (ka.get("median_s"),
                                                  ka.get("count")))
        uniq = {}
        for im in res4.images:
            uniq.setdefault(im["key"], im)
        rep.gate("six key images reassembled",
                 len(uniq) == 6 and
                 all(im["dims"] == (64, 64) for im in uniq.values()),
                 "keys %s, sizes %s" % (
                     sorted(uniq),
                     {k: (v["declared_length"], v["dims"])
                      for k, v in sorted(uniq.items())}))
        rep.gate("capture-4 input reports = 1A press+release",
                 [(r["code"], r["state"]) for r in res4.in_reports]
                 == [(1, 1), (1, 0)],
                 "got %s" % ([(r["code"], r["state"])
                              for r in res4.in_reports],))
        rep.add("histogram: %s" % dict(res4.histogram))

    if capture3:
        rep.add("")
        rep.add("--- Tier 2 decode: capture 3 (labeled input test) ---")
        t0 = time.time()
        res3 = decode_capture(capture3)
        rep.add("decoded in %.1f s; %d input reports" % (
            time.time() - t0, len(res3.in_reports)))
        rep.gate("capture-3 report count == 74",
                 len(res3.in_reports) == 74,
                 "got %d" % len(res3.in_reports))
        diff_input_map(rep, res3.input_map, "Tier 2 / capture 3")

        rep.add("")
        rep.add("--- Tier 1 replay session over capture 3 reports ---")
        raw_reports = [payload for _ts, _ep, payload in res3.in_lines
                       if len(payload) >= 11
                       and payload[:3] == b"ACK"]
        steps = [{"label": label,
                  "hint": "replay"} for label in PERFORMED_ORDER]
        session = GuidedSession(steps, ReplaySource(raw_reports,
                                                    delay=0.005),
                                step_timeout=10.0)
        session.run()
        session_entries = [{"code": r["code"], "kind": r["kind"]}
                           for r in session.results]
        diff_input_map(rep, session_entries, "Tier 1 replay")
        label_by_code = {code: label for code, (label, _k)
                         in GROUND_TRUTH_N3.items()}
        mislabeled = [r["label"] for r in session.results
                      if r["code"] is not None
                      and label_by_code.get(r["code"]) != r["label"]]
        rep.gate("Tier 1 replay: every step landed on its own control",
                 not mislabeled, "mislabeled: %s" % (mislabeled,))

    if res4 is not None:
        rep.add("")
        rep.add("--- Package generation (N3 proof package) ---")
        pkgdir = os.path.join(outdir, "N3-package")
        folder, zippath = write_package(
            res4, pkgdir, labels=N3_LABELS,
            extra_quirks=[
                "Bench rule (verified 2026-12-23): if the deck goes "
                "silent, power-cycle the DECK, not the host - a latched "
                "deck state only a true deck power cycle clears.",
                "Deck renders uploaded images rotated 90 degrees CCW "
                "natively; hosts pre-rotate (verified visually "
                "2026-12-23).",
            ])
        contents = []
        for root, _dirs, files in os.walk(folder):
            for name in files:
                contents.append(os.path.relpath(os.path.join(root, name),
                                                folder))
        rep.add("package folder: %s" % folder)
        for c in sorted(contents):
            rep.add("    %s" % c)
        rep.add("package zip: %s (%d bytes)" % (zippath,
                                               os.path.getsize(zippath)))
        rep.gate("package written", os.path.exists(
            os.path.join(folder, "profile.json")))

    rep.add("")
    rep.add("--- Change manifest / teardown ---")
    manifest = ChangeManifest(path=os.path.join(outdir, "changes.jsonl"))
    rep.add(manifest.teardown_report())
    rep.gate("manifest empty in v0.1 (no changes made)",
             len(manifest.entries()) == 0)

    rep.add("")
    rep.add("SELF-TEST RESULT: %s (%d failure(s))" % (
        "PASS" if rep.failures == 0 else "FAIL", rep.failures))
    with open(os.path.join(outdir, "selftest-report.txt"), "w",
              encoding="utf-8") as fh:
        fh.write("\n".join(rep.lines) + "\n")
    return 0 if rep.failures == 0 else 1


def main(argv):
    if "--selftest" in argv:
        i = argv.index("--selftest")
        outdir = argv[i + 1] if i + 1 < len(argv) else "selftest-out"
        cap3 = cap4 = None
        for flag, attr in (("--capture3", "cap3"), ("--capture4", "cap4")):
            if flag in argv:
                j = argv.index(flag)
                if attr == "cap3":
                    cap3 = argv[j + 1]
                else:
                    cap4 = argv[j + 1]
        return run_selftest(outdir, capture3=cap3, capture4=cap4)
    if "--decode" in argv:
        i = argv.index("--decode")
        res = decode_capture(argv[i + 1])
        print("identity:", res.identity)
        print("histogram:", dict(res.histogram))
        print("recipe:", [s["command"] for s in res.init_recipe])
        print("keep-alive:", res.keep_alive)
        print("input map:", [(hex(e["code"]), e["kind"])
                              for e in res.input_map])
        return 0
    print("usage: --selftest OUTDIR [--capture3 P] [--capture4 P] | "
          "--decode CAPTURE")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
