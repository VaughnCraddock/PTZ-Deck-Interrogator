# Release Notes - PTZ Deck Interrogator

## v0.1.0 - 2026-12-23

First build. The Interrogator's skeleton, with both ears working:

- **Preflight (read-only):** Windows/arch, admin, pending reboot, disk
  space, System Restore, driver-install policy, deck vendor software
  running, Companion state and ports, USBPcap state, competing captures,
  competing USB filter tools. Green/yellow/red with plain-language
  remedies. The app changes nothing and says so in the UI.
- **Identify:** enumerates HID devices and shows VID/PID, manufacturer /
  product / serial strings, and IN/OUT report sizes taken from each
  device's own report descriptor.
- **Companion:** detects an existing install (registry + filesystem),
  its version, running state, and ports 8000/16622/16623. An existing
  Companion is used as-is - never installed over, replaced, or
  duplicated. If absent, the app says so honestly (download flow is
  v0.2); v0.1 installs nothing.
- **USBPcap:** detects presence and version; if present, can start and
  stop a USBPcapCMD capture of a chosen root hub. No auto-install in
  v0.1 (install + reboot-resume + driver teardown is v0.2).
- **Tier 1 guided session:** direct HID listen (no admin). The user
  labels controls, the app calls them in order, records every report,
  and decodes the family input map live (code byte 9, state byte 10).
  Works with any HID device; a replay mode exercises the same engine
  from recorded reports.
- **Tier 2 offline decode:** parses USBPcap captures (pcapng and
  classic pcap) itself - device identity from descriptors, the ordered
  init recipe with relative timing, keep-alive interval, command
  histogram, key-image reassembly (JPEG size read from the image), and
  the input map. Ground-truth gate: on the 2026-12-22 N3 captures the
  decoded input map matches the bench-verified 18-input map line for
  line, and the init recipe decodes as DIS, CLE all, LBLIG, LIG 100,
  CLE all, six image uploads, CONNECT keep-alives at ~8 s.
- **Support package:** folder + zip with CODE-DOC.md (PROTOCOL-BRIEF
  shape), profile.json (schema ptz-deck-profile/1), the extracted key
  images, and deck-filtered evidence only (privacy rule: other devices
  on the hub are discarded).
- **Change manifest + teardown:** the append-only manifest architecture
  is in place; v0.1 records zero changes and the teardown screen
  verifies and reports exactly that.
