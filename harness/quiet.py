"""How busy the host is while hidden tests run.

A race test that catches a fault every time on a quiet host can miss it on a starved one, so a
scoring attempt starts only when enough of the processor is idle, and the idle percentages go
into the run record. The rule is the same for both arms.
"""
from __future__ import annotations

import re
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

MIN_IDLE = 60  # percent of the whole processor, before an attempt starts
MIN_SCAN_IDLE = 30  # before a scanner starts; its one repeat needs MIN_IDLE
WAIT_SECONDS = 600
MIN_MEDIAN = 30  # percent; an attempt with a lower median, or with no reading, is void
MAX_REPEATS = 2  # repeats of void attempts per build; after that the build waits for the operator


def idle_percent() -> float:
    """The idle share over about two seconds, on macOS or Linux."""
    if sys.platform == "darwin":
        out = subprocess.run(["top", "-l", "2", "-n", "0", "-s", "2"], capture_output=True, text=True,
                             check=True, timeout=60).stdout
        return float(re.findall(r"([0-9.]+)% idle", out)[-1])

    def ticks():
        fields = [int(x) for x in Path("/proc/stat").read_text().split("\n", 1)[0].split()[1:9]]
        return fields[3] + fields[4], sum(fields)
    idle, total = ticks()
    time.sleep(2)
    idle2, total2 = ticks()
    return 100 * (idle2 - idle) / max(1, total2 - total)


def wait_until_quiet(read=idle_percent, wait=WAIT_SECONDS, least=MIN_IDLE) -> float:
    """The idle percentage once it is at least `least`; exits, with nothing scored, if it stays lower."""
    best, end = 0.0, time.monotonic() + wait
    while True:
        now = read()
        if now >= least:
            return now
        best = max(best, now)
        if time.monotonic() >= end:
            sys.exit(f"the host is too busy to score: at most {best:.0f}% idle, {least}% needed; nothing started, start again later")


class Watch:
    """Samples the idle percentage in the background: `with Watch(start) as w: ...; w.summary()`."""

    def __init__(self, start: float, read=idle_percent, every: float = 15):
        self.start, self.read, self.every = start, read, every
        self.samples, self.stop = [], threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while not self.stop.is_set():
            try:
                self.samples.append(self.read())
            except Exception as exc:  # noqa: BLE001 - a failed reading must not end a scoring run
                print(f"idle reading failed: {type(exc).__name__}", file=sys.stderr)
            self.stop.wait(self.every)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(70)

    def summary(self) -> dict:
        s = self.samples
        return {"at_start": round(self.start, 1), "lowest": round(min(s), 1) if s else None,
                "median": round(statistics.median(s), 1) if s else None, "samples": len(s),
                "void": not s or statistics.median(s) < MIN_MEDIAN}
