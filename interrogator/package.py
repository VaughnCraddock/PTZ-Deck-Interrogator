"""Support-package generation: the Interrogator's deliverable.

From a Tier 2 decode (and/or a Tier 1 session), produce a folder + zip:

- CODE-DOC.md   - human-readable, in PROTOCOL-BRIEF.md shape
- profile.json  - machine-readable, for Lite to import and for Touch
                  firmware table generation
- images/       - the extracted key images (JPEG)
- evidence/     - the deck-filtered capture extract (this deck only -
                  the privacy rule) and the decoded input reports

Only claims the capture supports are stated as measured; anything else
is labelled as an open question, per the family evidence rule.
"""

import hashlib
import json
import os
import zipfile

from . import __version__

# Verified N3 labels (BENCH-DEVKIT.md, capture 3, 2026-12-22). Used when
# the caller asks for the N3 ground-truth label set.
N3_LABELS = {
    0x01: "1A", 0x02: "2A", 0x03: "3A",
    0x04: "1B", 0x05: "2B", 0x06: "3B",
    0x25: "1C", 0x30: "2C", 0x31: "3C",
    0x35: "K1 push", 0x33: "K2 push", 0x34: "K3 push",
    0x50: "K1 turn left", 0x51: "K1 turn right",
    0x90: "K2 turn left", 0x91: "K2 turn right",
    0x60: "K3 turn left", 0x61: "K3 turn right",
}


def _hexid(value):
    return "0x%04X" % value if value is not None else "unknown"


def build_profile(decode_res, labels=None, session_map=None):
    ident = decode_res.identity if decode_res else {}
    labels = labels or {}
    profile = {
        "schema": "ptz-deck-profile/1",
        "generated_by": "PTZ Deck Interrogator %s" % __version__,
        "device": {
            "manufacturer": ident.get("manufacturer"),
            "product": ident.get("product"),
            "vid": _hexid(ident.get("vid")),
            "pid": _hexid(ident.get("pid")),
            "serial": ident.get("serial"),
            "firmware": ident.get("firmware"),
        },
        "interfaces": [],
        "transport": {},
        "init_recipe": decode_res.init_recipe if decode_res else [],
        "keep_alive": decode_res.keep_alive if decode_res else None,
        "input_map": [],
        "image_spec": {},
        "quirks": list(decode_res.observations) if decode_res else [],
    }
    if decode_res:
        for iface in decode_res.interfaces:
            profile["interfaces"].append({
                "number": iface["number"],
                "class": iface["class"],
                "endpoints": [{
                    "address": "0x%02X" % ep["address"],
                    "direction": ep["direction"],
                    "type": ep["type"],
                    "max_packet": ep["max_packet"],
                } for ep in iface["endpoints"]],
            })
        out_sizes = [ep["max_packet"] for iface in decode_res.interfaces
                     for ep in iface["endpoints"]
                     if ep["direction"] == "out"
                     and ep["type"] == "interrupt"]
        in_sizes = [ep["max_packet"] for iface in decode_res.interfaces
                    for ep in iface["endpoints"]
                    if ep["direction"] == "in"
                    and ep["type"] == "interrupt"]
        profile["transport"] = {
            "out_report_bytes": max(out_sizes) if out_sizes else None,
            "in_report_bytes": max(in_sizes) if in_sizes else None,
        }
        for entry in decode_res.input_map:
            profile["input_map"].append({
                "label": labels.get(entry["code"]),
                "code": "0x%02X" % entry["code"],
                "kind": entry["kind"],
                "states": entry["states"],
                "report_count": entry["count"],
            })
        if decode_res.images:
            first = decode_res.images[0]
            profile["image_spec"] = {
                "format": "JPEG",
                "key_size_px": list(first["dims"]) if first["dims"]
                else None,
                "upload": "BAT header (length BE32 at offset 8, key at "
                          "offset 12), raw JPEG in full-size reports, "
                          "STP commit",
                "max_declared_bytes": max(
                    im["declared_length"] for im in decode_res.images),
                "keys_seen": sorted({im["key"]
                                     for im in decode_res.images}),
            }
    if session_map:
        have = {e["code"] for e in profile["input_map"]
                if e.get("code")}
        for entry in session_map:
            if entry.get("code") is not None:
                profile["input_map"].append({
                    "label": entry["label"],
                    "code": "0x%02X" % entry["code"],
                    "kind": entry["kind"],
                    "states": entry.get("states", []),
                    "source": "tier1-session",
                })
            else:
                profile["input_map"].append({
                    "label": entry["label"], "code": None,
                    "kind": entry["kind"],
                    "signature": entry.get("signature"),
                    "source": "tier1-session",
                })
    return profile


def _code_doc(profile, decode_res):
    d = profile["device"]
    lines = []
    lines.append("# Protocol brief - %s (VID %s, PID %s)" % (
        d.get("product") or "unknown deck", d["vid"], d["pid"]))
    lines.append("")
    lines.append("Generated by PTZ Deck Interrogator %s from a USBPcap "
                 "capture decode. Claims below are measured from the "
                 "capture unless marked otherwise." % __version__)
    lines.append("")
    lines.append("## 0. Identity")
    lines.append("")
    lines.append("- Manufacturer: %s" % (d.get("manufacturer") or
                                          "unknown"))
    lines.append("- Product: %s" % (d.get("product") or "unknown"))
    lines.append("- VID / PID: %s / %s" % (d["vid"], d["pid"]))
    lines.append("- Serial: %s" % (d.get("serial") or "unknown"))
    lines.append("- Firmware: %s" % (
        d.get("firmware") or
        "not read in this capture (no version probe was recorded)"))
    lines.append("")
    lines.append("## 1. Transport")
    lines.append("")
    for iface in profile["interfaces"]:
        lines.append("- Interface %d (class 0x%02X):" % (
            iface["number"], iface["class"]))
        for ep in iface["endpoints"]:
            lines.append("  - EP %s %s %s, max packet %d bytes" % (
                ep["address"], ep["direction"], ep["type"],
                ep["max_packet"]))
    t = profile["transport"]
    lines.append("- Host->deck report size: %s bytes; deck->host: %s "
                 "bytes" % (t.get("out_report_bytes"),
                            t.get("in_report_bytes")))
    lines.append("")
    if decode_res:
        lines.append("## 2. Host command set (measured histogram)")
        lines.append("")
        for name, count in decode_res.histogram.most_common():
            lines.append("- %s: %d" % (name, count))
        lines.append("")
    lines.append("## 3. Init recipe (ordered, from capture start)")
    lines.append("")
    if profile["init_recipe"]:
        lines.append("| t (s) | Step | Command | Detail |")
        lines.append("|---|---|---|---|")
        for step in profile["init_recipe"]:
            detail = step.get("detail") or (
                "key %s, %s JPEG bytes, commit %s" % (
                    step.get("key"), step.get("jpeg_length"),
                    step.get("commit")) if step["command"] == "BAT"
                else "")
            lines.append("| %.6f | %s | %s | %s |" % (
                step["t_offset"], step["step"], step["command"], detail))
    else:
        lines.append("No init sequence was decoded.")
    lines.append("")
    ka = profile["keep_alive"]
    if ka:
        lines.append("Keep-alive: %s, %d seen, intervals %s, median "
                     "%s s." % (ka["command"], ka["count"],
                                ka["intervals_s"], ka["median_s"]))
        lines.append("")
    lines.append("## 4. Input map (measured)")
    lines.append("")
    lines.append("| Label | Code | Kind | States seen | Reports |")
    lines.append("|---|---|---|---|---|")
    for e in profile["input_map"]:
        lines.append("| %s | %s | %s | %s | %s |" % (
            e.get("label") or "(assign)", e.get("code") or "-",
            e["kind"], e.get("states", ""), e.get("report_count", "")))
    lines.append("")
    lines.append("Report shape (family): bytes 0-2 \"ACK\", bytes 5-6 "
                 "\"OK\", code at byte 9, state at byte 10 "
                 "(1 = press, 0 = release; rotation reports carry "
                 "state 0, one per detent).")
    lines.append("")
    lines.append("## 5. Key images")
    lines.append("")
    spec = profile["image_spec"]
    if spec:
        lines.append("- Format: %s, size %s px" % (
            spec["format"], spec.get("key_size_px")))
        lines.append("- Upload: %s" % spec["upload"])
        lines.append("- Largest declared image: %s bytes; keys seen: "
                     "%s" % (spec["max_declared_bytes"],
                             spec["keys_seen"]))
        lines.append("- Display rotation: NOT determined by the "
                     "capture - the host prepares images; verify "
                     "visually per methodology phase 4.")
    else:
        lines.append("No image uploads were decoded.")
    lines.append("")
    lines.append("## 6. Quirks and observations")
    lines.append("")
    if profile["quirks"]:
        for q in profile["quirks"]:
            lines.append("- %s" % q)
    else:
        lines.append("- None recorded.")
    lines.append("")
    lines.append("## 7. Evidence")
    lines.append("")
    lines.append("See evidence/ in this package: the deck-filtered "
                 "capture extract (this device only) and the decoded "
                 "input reports. Other devices on the hub were "
                 "discarded, per the privacy rule.")
    lines.append("")
    return "\n".join(lines)


def write_package(decode_res, outdir, labels=None, session_map=None,
                  extra_quirks=None):
    """Write the package folder + a zip beside it. Returns (folder, zip)."""
    profile = build_profile(decode_res, labels=labels,
                            session_map=session_map)
    if extra_quirks:
        profile["quirks"].extend(extra_quirks)
    os.makedirs(outdir, exist_ok=True)
    imgdir = os.path.join(outdir, "images")
    evdir = os.path.join(outdir, "evidence")
    os.makedirs(imgdir, exist_ok=True)
    os.makedirs(evdir, exist_ok=True)

    with open(os.path.join(outdir, "profile.json"), "w",
              encoding="utf-8") as fh:
        json.dump(profile, fh, indent=2)
    with open(os.path.join(outdir, "CODE-DOC.md"), "w",
              encoding="utf-8") as fh:
        fh.write(_code_doc(profile, decode_res))

    if decode_res:
        seen_keys = set()
        for im in decode_res.images:
            if im["key"] in seen_keys:
                continue  # later rounds re-send the same key image
            seen_keys.add(im["key"])
            digest = hashlib.sha256(im["data"]).hexdigest()
            name = "key-%s-%s.jpg" % (im["key"], digest[:8])
            with open(os.path.join(imgdir, name), "wb") as fh:
                fh.write(im["data"])
        with open(os.path.join(evdir, "deck-traffic-extract.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write("# host -> deck (this device only)\n")
            for ts, ep, payload in decode_res.out_lines:
                fh.write("%.9f\t0x%02x\t%s\n" % (ts, ep, payload.hex()))
            fh.write("# deck -> host (this device only)\n")
            for ts, ep, payload in decode_res.in_lines:
                fh.write("%.9f\t0x%02x\t%s\n" % (ts, ep, payload.hex()))
        with open(os.path.join(evdir, "input-reports.txt"), "w",
                  encoding="utf-8") as fh:
            for rep in decode_res.in_reports:
                fh.write("%.9f code=0x%02X state=%d\n" % (
                    rep["ts"], rep["code"], rep["state"]))

    zippath = outdir.rstrip("/\\") + ".zip"
    with zipfile.ZipFile(zippath, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _dirs, files in os.walk(outdir):
            for name in files:
                full = os.path.join(root, name)
                zf.write(full, os.path.relpath(full, outdir))
    return outdir, zippath
