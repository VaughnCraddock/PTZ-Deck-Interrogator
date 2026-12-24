"""Change manifest - the append-only log of everything this app changes.

Design rule (INTERROGATOR-DESIGN.md): from the first minute, the app logs
every change IT makes into a manifest, and teardown reverses exactly the
manifest - nothing more, nothing less.

v0.1 makes NO changes to the PC (preflight is read-only, nothing is
installed), so in practice the manifest stays empty. The architecture is
here and exercised so v0.2's installs slot into it.
"""

import json
import os
import time


class ChangeManifest:
    """Append-only JSONL log. Each entry carries its own reversal data."""

    def __init__(self, path=None):
        if path is None:
            base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
            path = os.path.join(base, "PTZDeckInterrogator", "changes.jsonl")
        self.path = path
        self._entries = []
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        try:
                            self._entries.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass

    def record(self, kind, description, reversal):
        """Log one change this app made, with the data needed to undo it.

        kind: short machine name, e.g. 'install', 'setting', 'file'.
        reversal: dict describing how to reverse it, e.g.
        {'action': 'uninstall', 'target': 'USBPcap'}.
        """
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "kind": kind,
            "description": description,
            "reversal": reversal,
            "reversed": False,
        }
        self._entries.append(entry)
        folder = os.path.dirname(self.path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        return entry

    def entries(self):
        return list(self._entries)

    def pending(self):
        return [e for e in self._entries if not e.get("reversed")]

    def mark_reversed(self, entry):
        entry["reversed"] = True
        # Rewrite the whole log; it is small by design.
        folder = os.path.dirname(self.path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as fh:
            for e in self._entries:
                fh.write(json.dumps(e) + "\n")

    def teardown_report(self):
        """Human-readable teardown verification."""
        pending = self.pending()
        if not self._entries:
            return (
                "Change manifest is empty: this app made no changes to this "
                "PC, so there is nothing to undo. (v0.1 is read-only: "
                "preflight reports only, nothing is installed or modified.)"
            )
        if not pending:
            return (
                "All %d recorded change(s) have been reversed. "
                "This PC is back as it was." % len(self._entries)
            )
        lines = [
            "%d change(s) are still awaiting reversal:" % len(pending)
        ]
        for e in pending:
            lines.append("- [%s] %s" % (e["kind"], e["description"]))
        return "\n".join(lines)
