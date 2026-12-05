"""Opt-in full-packet recording for `spoof --pcap FILE`.

The default is metadata-only. When asked, this writes the exact packets the
analyzers see — one copy each, after PacketProcessor's de-dup filter — to a
pcap file Wireshark opens. HTTPS payloads stay encrypted; recording them
doesn't decrypt them (the start-of-session banner says so).

The capture thread only drops each packet onto a queue; a background writer
thread does the file I/O, so recording never slows capture. The file is
created 0600 without following symlinks and, under sudo, handed back to the
real user by file descriptor. Recording stops
(but monitoring continues) once `--pcap-max-mb` is reached; a single warning
is printed.
"""

from __future__ import annotations

import queue
import threading
from pathlib import Path

from . import paths

from scapy.layers.inet import IP
from scapy.layers.l2 import Ether

try:
    from scapy.layers.inet6 import IPv6
except Exception:  # pragma: no cover
    IPv6 = None  # type: ignore

from scapy.utils import PcapWriter

_QUEUE_MAX = 20000       # bounded: if the writer falls behind, drop, don't grow


class PcapRecorder:
    """A packet tap that writes to a pcap file off the capture hot path."""

    def __init__(self, path, max_bytes: int, devices=None,
                 warn=print, give_back=None, writer=None):
        self.path = Path(path)
        self.max_bytes = int(max_bytes)
        self._macs, self._ips = _split_devices(devices or [])
        self._warn = warn
        self._give_back = give_back
        self._q: "queue.Queue" = queue.Queue(maxsize=_QUEUE_MAX)
        self._writer = writer
        self._bytes = 0
        self.packets = 0
        self.dropped = 0
        self.stopped = False      # recording halted (size limit) — skip writes
        self._closed = False      # shutting down — stop accepting new packets
        self._warned = False
        self._thread: threading.Thread | None = None

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> None:
        if self._writer is None:
            # Root writes this file wherever the user pointed it, so: never
            # follow a symlink (O_NOFOLLOW; an existing symlink is refused), only
            # truncate a plain single-link file after checking it, and hand the
            # open descriptor back to the user (fchown), not the path.
            try:
                fh = paths.open_private(self.path, mode=0o600)
            except OSError as e:
                raise SystemExit(f"  Can't record to {self.path}: {e}. Nothing was changed.")
            self._writer = PcapWriter(fh, sync=False)
        if self._give_back is not None:
            self._give_back(self.path)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def tap(self, pkt) -> None:
        """Capture-thread entry point: enqueue and return immediately."""
        if self.stopped or self._closed:
            return
        if (self._macs or self._ips) and not self._matches(pkt):
            return
        try:
            self._q.put_nowait(pkt)
        except queue.Full:
            self.dropped += 1

    def close(self) -> None:
        # Stop accepting packets, but let the writer drain what's queued (don't
        # set `stopped`, which would make it skip them).
        self._closed = True
        self._q.put(None)   # sentinel to wake the writer
        if self._thread is not None:
            self._thread.join(timeout=5)
        if self._writer is not None:
            try:
                self._writer.close()
            except Exception:
                pass
        if self._give_back is not None:
            self._give_back(self.path)

    # -- internals ---------------------------------------------------------
    def _run(self) -> None:
        while True:
            pkt = self._q.get()
            if pkt is None:
                break
            if self.stopped:
                continue
            try:
                self._writer.write(pkt)
                self._bytes += len(bytes(pkt)) + 16   # + pcap per-record header
                self.packets += 1
            except Exception:
                continue
            if self._bytes >= self.max_bytes and not self.stopped:
                self._hit_limit()

    def _hit_limit(self) -> None:
        self.stopped = True
        if not self._warned:
            self._warned = True
            mb = self.max_bytes / (1024 * 1024)
            self._warn(f"  ! pcap size limit reached ({mb:.0f} MB) — recording stopped "
                       f"(still monitoring). File: {self.path}")

    def _matches(self, pkt) -> bool:
        if Ether in pkt:
            e = pkt[Ether]
            if (e.src or "").lower() in self._macs or (e.dst or "").lower() in self._macs:
                return True
        for layer in (IP, IPv6):
            if layer is not None and layer in pkt:
                if pkt[layer].src in self._ips or pkt[layer].dst in self._ips:
                    return True
        return False


def _split_devices(devices):
    """Partition --pcap-device values into a MAC set and an IP set.

    A MAC has exactly five colons; anything else is treated as an IP (v4 or v6).
    """
    macs, ips = set(), set()
    for raw in devices:
        d = (raw or "").strip()
        if not d:
            continue
        if d.count(":") == 5:
            macs.add(d.lower())
        else:
            ips.add(d)
    return macs, ips
