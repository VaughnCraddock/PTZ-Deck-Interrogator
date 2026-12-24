# PTZ Deck Interrogator - Design

Named by Vaughn, 2026-12-23 ("PTZ Deck Interrogator - it interrogates decks
until they confess their protocols"). Third member of the PTZ Deck family:
Lite runs the cameras, Touch is the hardware, the Interrogator makes new
decks talk.

## Purpose

A Windows app Vaughn can SEND to another person (Sam, Jason, AV crew) to run
on their own PC with their own macro deck. It temporarily configures that PC
to capture the deck's USB traffic, walks the user through working every
control, decodes the protocol, and produces the support package needed to add
that deck to PTZ Deck Lite and PTZ Deck Touch.

It productizes the manual protocol hunt of 2026-12-22 (see METHODOLOGY.md,
phases 0-6) that produced the N3's PROTOCOL-BRIEF.md.

## Session flow

1. **Identify (no admin).** Enumerate the deck: VID/PID, serial, device
   strings, HID report descriptor (packet sizes come from this alone).
   Passive by default; a firmware-version probe only where the family allows
   it; nothing is ever written to the deck without the user saying so.
2. **Known-good host.** HARD RULE (Vaughn, 2026-12-23): if Companion
   already exists on the PC, USE IT - never install over it, never replace
   it, never run a second copy. Any setting the session must change inside
   their Companion (e.g. enabling the Mirabox surface integration) goes in
   the change manifest and is restored at teardown like everything else.
   Only when Companion is genuinely absent:
   - Offer to download the OFFICIAL Bitfocus installer and run it
     silently, with the user's own click as consent. (No official portable
     build exists; the installer is ~293 MB, NSIS, signed, silent-capable.)
   - Bundling a copy inside the app is the fallback only, and only after a
     proper read of Companion's custom license file (open item below).
   The vendor's own software is the tiebreaker host only (per methodology).
3. **Capture setup.** The only real install is USBPcap (tiny signed setup,
   GPL driver + BSD command-line capture tool). Needs admin + one reboot.
   The app is session-stateful: it sets up, asks for the reboot, relaunches
   afterward and resumes exactly where it left off. No Wireshark on the
   remote PC - the app drives USBPcapCMD headlessly and parses captures
   itself.
4. **Guided input session.** The app shows a grid, the user labels the
   controls from a photo/layout, then the app calls each control one at a
   time ("press 1A", "turn K1 left", "swipe the touch bar") while the user
   works the deck. Every report is recorded; code/state bytes are decoded
   automatically into a draft input map. The user's eyes confirm which
   physical control is which - that stays human by design.
5. **Host-traffic decode.** From the Companion capture: connect/init sequence
   in order with timing, keep-alive interval, command opcodes, brightness
   command + value position, image uploads reassembled into the actual
   picture files (size + rotation rule noted).
6. **Package.** One zip the user sends back to Vaughn. Nothing leaves their
   PC automatically.

## Two capture tiers

- **Tier 1 - direct HID listen (no admin, no install).** The app reads the
  deck's own input reports directly. Builds the complete input map
  (presses, releases, knob turns, pushes, touch taps/swipes).
- **Tier 2 - USBPcap full conversation (admin + reboot).** Adds everything
  the host sends: init recipe, image pipeline, settings commands.

## Privacy rule (designed in)

A USB capture sees every device on the root hub, keyboards and mice
included. The app filters to the target deck only and discards all other
traffic. The package contains only the deck's data. The user chooses to send
the file; the app uploads nothing.

## THE DELIVERABLE - the support package

Two halves, one package:

### A. The code doc (human-readable, PROTOCOL-BRIEF.md shape)
- Identity block: VID/PID, serial, firmware string, descriptor summary
- Interface + endpoint map: interfaces, IN/OUT endpoints, packet sizes
- Init recipe: ordered host->deck steps with timing, keep-alive interval,
  and explicit do-not-send items (e.g. commands that render nothing or
  disturb the deck)
- Input map table: every control - user label, code byte(s), press/release
  semantics, turn direction codes, touch zones and swipe reports
- Output spec: per-surface image size, upload framing (header, chunking,
  commit command), brightness command + value offset, rotation rule
- Quirks: latched states, replug behavior, silence/repaint quirks, anything
  that bit us on the N3 (power-cycle-the-deck rule and its kin)
- Raw evidence: trimmed capture (deck traffic only) + extracted key images

### B. The machine-readable profile (what the products eat)
- JSON profile for **PTZ Deck Lite** to import as a deck profile
- C-ready tables for **PTZ Deck Touch** firmware (same generation pattern as
  the relay's key_images.h): input map constants, image tables, per-device
  profile struct selected by VID/PID + firmware string

Map a deck once; both products consume the result.

## First tests

1. Our own N3 - the answers are already known and verified, so it is the
   ground-truth check for the app's decoding.
2. The Mirabox/VSDinside N4 if purchased - protocol generation 3 (different
   commit command, 112x112 key images, touch strip); Companion already
   supports it, so phase 1 is pre-proven.

## Open items

- Read Companion's LICENSE file properly before any commercial bundling;
  the download-on-demand route avoids the question for crew use.
- NSIS-extract "portable Companion" route: unverified, not needed if the
  download route works.
- Whether Tier 1 HID listening works while Companion holds the deck on
  Windows (shared access on vendor usage pages) - bench question for the
  first build; Tier 2 capture does not depend on it.

## Preflight conflict check (Vaughn, 2026-12-23)

Before the app changes ANYTHING, it verifies its software will not conflict
with the PC's current software - in either direction. Every check reports
green / yellow / red in plain language, with the remedy. A red stops the
session until the user resolves it. The app never kills a process or
removes someone else's software on its own - it asks.

Checks:
- **Deck vendor software running.** Mirabox Stream Dock / VSD Craft /
  Ajazz / Elgato apps claim exclusive access to the deck (Companion's own
  docs: OEM software must not be running, not even minimized to the tray).
  Detect the process, ask the user to close it, re-check.
- **Companion state.** Already installed? Which version? Already running
  (its web UI holds port 8000; Satellite holds 16622/16623)? Use what is
  there; never install a second copy over a healthy one.
- **USBPcap state.** Already installed (often bundled with Wireshark)?
  Which version? Never downgrade or blindly overwrite - use the existing
  one if it is new enough.
- **Competing captures.** Wireshark/tshark or another analyzer already
  capturing on the same root hub - wait or ask, never fight for the hub.
- **Competing USB filter tools.** Other USB analyzer/filter drivers
  (USBlyzer, Device Monitoring Studio class) can stack badly with
  USBPcap's filter driver - flag for the user before installing.
- **Machine basics.** Windows 10/11 x64, admin rights actually available,
  no pending-reboot state (half-finished updates make driver installs
  flaky), System Restore available for the safety-net restore point.
- **Disk space.** Companion needs ~300 MB to install; a long capture can
  pass 1 GB (our own capture 1 was 1.58 GB). Check before, not during.
- **Managed-PC policy.** If group policy blocks driver installs, detect
  the refusal, stop gracefully, and report it plainly - never half-install.

And the reverse direction is verified too: after teardown (below), the app
confirms the deck enumerates again and the user's own software (vendor app
or their Companion) sees it - proof our visit did not break their setup.

## Clean teardown - return the PC to its prior state (Vaughn, 2026-12-23)

Non-negotiable: when the session ends, the PC goes back to how it was.

- **Change manifest.** From the first minute, the app logs every change IT
  makes (installs, settings, files, config edits) into a manifest. Teardown
  reverses exactly the manifest - nothing more, nothing less.
- **Snapshot first.** Before changing anything, the app offers/creates a
  Windows restore point as a safety net (the manifest is the real undo;
  the restore point is the belt to its suspenders).
- **Remove what the app installed.** USBPcap comes back off via its own
  uninstaller; Companion is uninstalled ONLY if the app installed it - a
  pre-existing Companion install is never touched.
- **Restore settings.** Any setting the app changed (Companion config,
  capture settings) is put back from the values recorded in the manifest.
- **Remove working files.** Capture temp files, session state, and the
  app's working folder are cleaned up. The ONLY thing that stays is the
  support package, in a place the user chose.
- **Honest reboot note.** Removing a USB filter driver can ask for one
  more reboot; the app says so plainly and lets the user reboot now or
  later - the removal is queued correctly either way.
- **Verify.** Teardown ends by checking the manifest is fully reversed
  (driver gone, installs gone, settings restored) and shows the user a
  short "your PC is back as it was" confirmation listing what was undone.

## Distribution - Windows Store companion app? (Vaughn idea, 2026-12-23)

Vaughn's suggestion: ship the Interrogator as another Windows Store app,
a companion listing alongside PTZ Deck Lite (Store ID 9PM6X15RV2NJ) and
Touch. Analysis recorded the same night:

- **For it:** distribution becomes a Store link instead of an emailed exe -
  no SmartScreen warnings for the recipient, Store signing, automatic
  updates, and it matches how Sam/Jason already receive Lite. The proven
  submission route (Partner Center browser task) already exists.
- **The tension:** Store apps are MSIX-packaged and sandboxed, and a
  packaged app CANNOT elevate. The v0.2 flagship powers - installing the
  USBPcap driver, reboot-resume, silent Companion install, driver
  teardown - all need an elevated external process. Store certification
  also scrutinizes apps that install drivers/other software.
- **What fits the Store cleanly:** the entire v0.1 feature set - preflight
  (report-only), identify, existing-Companion use, Tier 1 guided HID
  mapping, Tier 2 offline capture decode, package generation. None of it
  needs admin.
- **Working recommendation (Vaughn's call):** one codebase, two editions.
  The Store edition carries the no-admin feature set; a direct-download
  edition carries the PC setup/teardown powers for when they are needed.
  Decide after v0.1 proves out; the v0.1 build is identical either way
  (same exe, MSIX staging like Lite's v3.0.0 method if Store-bound).

## Status

Design settled in conversation with Vaughn, 2026-12-23 evening.
Vaughn approved the build 2026-12-23 ~21:15 EST.

**v0.1.0 BUILT AND VERIFIED 2026-12-23 night** (see BUILD-LOG.md in the
interrogator project folder for the full evidence trail):

- Exe: interrogator/dist/PTZ-Deck-Interrogator.exe, 12,745,317 bytes,
  SHA-256 a30ad33372026c99486a3288dc03c9bad81e7f236d6b5adb5d512ba13d717d09,
  PE subsystem MEASURED = 2 (Windows GUI).
- The exe's own self-test passes 0 failures on VCCHomeOfficePC against
  the real captures: preflight report, HID enumeration (31 interfaces),
  capture 4 decode (serial, init recipe, keep-alive median 8.007 s, six
  64x64 key images, 1A press+release), capture 3 decode (74 reports,
  input map 18/18 vs verified ground truth), Tier 1 replay 18/18,
  proof package written, manifest empty.
- Live smokes on the PC: Tier 1 open+listen on three real vendor HID
  interfaces (clean, 0 reports with nobody pressing); USBPcapCMD
  start/stop capture via the app (file verified parseable, 6,230
  data-bearing packets read back by the app's own parser).
- N3 proof package: interrogator/proof-package/ (CODE-DOC.md,
  profile.json, six key images, evidence extracts, zip).
- NOT yet proven: live Tier 1 against the real N3 deck (needs the deck
  plugged into a PC running the app - Vaughn's step); live Tier 2
  capture of the deck on the PC (same reason).
- v0.2 scope unchanged: installs, reboot-resume, driver teardown,
  Companion download flow.
