"""rf-siem bridge: ESP32-C3 boards on USB -> Wazuh event file + live view in the browser.

  py host/bridge.py                     read every board, live view at http://127.0.0.1:8765
  py host/bridge.py --record FILE       the same, and save a recording
  py host/bridge.py --replay FILE       play a recording, no board needed

A recording holds only events without MAC addresses or network names. A replay never
writes to the Wazuh event file, so old data cannot raise new alerts.
"""
import argparse
import collections
import http.server
import json
import os
import pathlib
import queue
import shutil
import signal
import sys
import threading
import time

import serial
from serial.tools import list_ports

import devices
import presence

BOARD_USB_VID = 0x303A          # Espressif: the ESP32-C3's own USB
SENSOR_ID = "esp32c3-rf"
HTTP_HOST = "127.0.0.1"         # this PC only
HTTP_PORT = 8765
CONFIG = pathlib.Path(__file__).parent / "config.json"
PAGE = pathlib.Path(__file__).parent / "web" / "index.html"
DEFAULT_OUT = pathlib.Path(os.environ["ProgramData"]) / "rf-siem" / "events.json"
ROTATE_BYTES = 50 * 1024 * 1024
OFFLINE_AFTER_S = 3.0           # the board sends several lines per second in both modes
MAX_LINE_BYTES = 4096

NUMBER = (int, float)
DEAUTH_FIELDS = {"bssid": (str,), "src": (str,), "dst": (str,), "reason": (int,), "count": (int,),
                 "window_ms": (int,), "rssi": (int,), "ch": (int,)}
# What the board sends. The bridge adds "board" to every event, "home" to the motion events
# and "private_mac" to the device events.
BOARD_FIELDS = {
    "channel": {"sweep": (int,), "ch": (int,), "frames": (int,), "bytes": (int,), "rssi_max": (int,),
                "deauth": (int,)},
    "deauth": DEAUTH_FIELDS,
    "disassoc": DEAUTH_FIELDS,
    "beacon": {"bssid": (str,), "ssid": (str,), "hidden": (bool,), "enc": (bool,), "rssi": (int,), "ch": (int,)},
    "device": {"mac": (str,), "bssid": (str,), "joined": (bool,), "rssi": (int,), "ch": (int,)},
    "motion_sample": {"score": NUMBER, "threshold": NUMBER, "state": (str,)},
    "motion": {"score": NUMBER, "threshold": NUMBER, "state": (str,)},
    "heartbeat": {"mode": (str,), "uptime_s": (int,), "dropped": (int,)},
}
MOTION_EVENTS = {"motion_sample", "motion"}
MOTION_STATES = {"motion", "idle", "unavailable"}
MODES = {"sniffer", "motion"}
TO_WAZUH = {"deauth", "disassoc", "beacon", "device", "motion", "heartbeat"}
TO_VIEWER = {"channel", "deauth", "disassoc", "motion_sample", "motion", "heartbeat"}
RECORDED = {"channel", "motion_sample", "motion", "heartbeat"}    # no MACs, no network names
HISTORY = {"channel": 13 * 70, "motion_sample": 240}              # what the page can draw


def log(message):
    print(f"{time.strftime('%H:%M:%S')} {message}", file=sys.stderr, flush=True)


def to_json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


# ------------------------------------------------------------------ input
def refuse_constant(name):
    raise ValueError(f"{name} is not valid JSON")


def problem_with(event):
    """Return why this event breaks the event table, or None if it is fine."""
    if type(event) is not dict or "sensor" not in event or "event" not in event:
        return "no sensor or event field"
    if event["sensor"] != SENSOR_ID:
        return "unknown sensor"
    kind = event["event"]
    if type(kind) is not str or kind not in BOARD_FIELDS:
        return "unknown event"
    fields = BOARD_FIELDS[kind]
    if set(event) != {"sensor", "event"} | set(fields):
        return "wrong fields"
    for name, types in fields.items():
        if type(event[name]) not in types:
            return f"wrong type for {name}"
    if kind == "channel" and not 1 <= event["ch"] <= 13:
        return "channel out of range"
    if kind == "device" and not (devices.MAC.fullmatch(event["mac"]) and devices.MAC.fullmatch(event["bssid"])):
        return "not a MAC address"
    if kind in MOTION_EVENTS and event["state"] not in MOTION_STATES:
        return "unknown motion state"
    if kind == "heartbeat" and event["mode"] not in MODES:
        return "unknown mode"
    return None


def parse_line(raw):
    """Return the event in one serial line, or None after logging why it was rejected."""
    line = raw.decode("utf-8", "replace").strip()
    try:
        event = json.loads(line, parse_constant=refuse_constant)
    except ValueError as error:
        log(f"rejected line, not JSON ({error}): {line[:120]!r}")
        return None
    problem = problem_with(event)
    if problem is not None:
        log(f"rejected line, {problem}: {line[:120]!r}")
        return None
    return event


# ------------------------------------------------------------------ outputs
class EventFile:
    """The file the Wazuh agent follows, one JSON object per line."""

    def __init__(self, path, rotate_bytes):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.rotate_bytes = rotate_bytes
        self.file = open(path, "a", encoding="ascii", newline="\n")

    def write(self, event):
        if self.file.tell() >= self.rotate_bytes:
            self.rotate()
        self.file.write(to_json(event) + "\n")
        self.file.flush()

    def rotate(self):
        # Copy, then empty the same file. Renaming can fail on Windows while the agent has it open.
        shutil.copyfile(self.path, self.path.with_name(self.path.name + ".1"))
        self.file.truncate(0)
        self.file.seek(0)
        log(f"rotated {self.path}")


class Recorder:
    def __init__(self, path):
        self.file = open(path, "w", encoding="ascii", newline="\n")
        self.start = time.monotonic()

    def write(self, event):
        data = {name: value for name, value in event.items() if name != "board"}    # may be a room name
        self.file.write(to_json({"t": round(time.monotonic() - self.start, 3), "data": data}) + "\n")
        self.file.flush()


class Subscription:
    """One open browser page. Use with `with`, so it is removed when the page closes."""

    def __init__(self, hub):
        self.hub = hub
        self.messages = queue.Queue(maxsize=5000)

    def __enter__(self):
        self.hub.add(self)
        return self.messages

    def __exit__(self, *exc_info):
        self.hub.remove(self)


class Hub:
    """Passes events to every open page, and tells them which sensors are alive.

    The page shows one sniffer and one motion board. If there are more, it stays with the
    first one of each kind until that one goes silent."""

    def __init__(self, source):
        self.source = source    # "live" or "recorded"
        self.lock = threading.Lock()
        self.subscriptions = set()
        self.history = {kind: collections.deque(maxlen=size) for kind, size in HISTORY.items()}
        self.shown = {}    # mode -> (board, time of its last event)

    def is_online(self, mode):
        return time.monotonic() - self.shown[mode][1] < OFFLINE_AFTER_S

    def status(self):
        return "status", {"source": self.source, "sensors": {mode: self.is_online(mode) for mode in self.shown}}

    def add(self, subscription):
        with self.lock:
            for events in self.history.values():
                for event in events:
                    subscription.messages.put_nowait(("message", event))
            subscription.messages.put_nowait(self.status())
            self.subscriptions.add(subscription)

    def remove(self, subscription):
        with self.lock:
            self.subscriptions.discard(subscription)

    def send(self, message):
        for subscription in self.subscriptions:
            if not subscription.messages.full():    # a stuck page misses events, nobody else does
                subscription.messages.put_nowait(message)

    def publish(self, event, board):
        kind = event["event"]
        if kind == "heartbeat":
            mode = event["mode"]
        else:
            mode = "motion" if kind in MOTION_EVENTS else "sniffer"
        with self.lock:
            if mode in self.shown and self.shown[mode][0] != board and self.is_online(mode):
                return
            # A board that got the other firmware leaves its old panel. A recording can hold both kinds.
            if self.source == "live":
                self.shown = {m: shown for m, shown in self.shown.items() if m == mode or shown[0] != board}
            self.shown[mode] = (board, time.monotonic())
            if kind in self.history:
                self.history[kind].append(event)
            if kind in TO_VIEWER:
                self.send(("message", event))

    def send_status_forever(self):
        while True:
            time.sleep(1)
            with self.lock:
                self.send(self.status())


# ------------------------------------------------------------------ web page
class Handler(http.server.BaseHTTPRequestHandler):
    hub = None    # set in main()

    def do_GET(self):
        # Refuse other host names, so a website cannot reach this page through DNS tricks.
        if self.headers["Host"] not in (f"{HTTP_HOST}:{HTTP_PORT}", f"localhost:{HTTP_PORT}"):
            self.send_error(403)
        elif self.path == "/":
            self.send_page()
        elif self.path == "/events":
            self.send_events()
        else:
            self.send_error(404)

    def send_page(self):
        body = PAGE.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_events(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        with Subscription(self.hub) as messages:
            while True:
                name, data = messages.get()
                self.wfile.write(f"event: {name}\ndata: {to_json(data)}\n\n".encode("ascii"))

    def log_message(self, *args):
        pass    # no line per request


class Server(http.server.ThreadingHTTPServer):
    allow_reuse_address = False    # on Windows, True would let two bridges share the port
    daemon_threads = True

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], ConnectionError):
            return    # the browser tab was closed
        super().handle_error(request, client_address)


# ------------------------------------------------------------------ sources
class Bridge:
    def __init__(self, hub, event_file, recorder, people, known_devices, board_names):
        self.hub = hub
        self.event_file = event_file
        self.recorder = recorder
        self.people = people
        self.known_devices = known_devices
        self.board_names = board_names    # USB serial number -> name
        self.lock = threading.Lock()      # each board has its own thread

    def handle(self, event, board):
        with self.lock:
            if event["event"] == "device":
                if not self.known_devices.is_news(event):
                    return    # a neighbour's device, or one we know
                event["private_mac"] = devices.is_private(event["mac"])
            if event["event"] in MOTION_EVENTS:
                event["home"] = self.people.state
            event["board"] = board
            if event["event"] in TO_WAZUH:
                self.event_file.write(event)
            if self.recorder is not None and event["event"] in RECORDED:
                self.recorder.write(event)
        self.hub.publish(event, board)

    def name_of(self, port):
        if port.serial_number in self.board_names:
            return self.board_names[port.serial_number]
        return port.device

    def read_board(self, port, name):
        """Runs in its own thread. Unplugging the board raises, which ends the thread."""
        board = serial.Serial(baudrate=115200, timeout=1)
        board.port = port
        board.dtr = False    # both low, so opening the port does not reset the board
        board.rts = False
        with board:    # opens the port, and closes it if the board is unplugged
            log(f"reading the board on {port}, name: {name}")
            buffer = b""
            while True:
                buffer += board.read(board.in_waiting or 1)
                *lines, buffer = buffer.split(b"\n")
                for line in lines:
                    event = parse_line(line)
                    if event is not None:
                        self.handle(event, name)
                if len(buffer) > MAX_LINE_BYTES:
                    log(f"rejected line, too long: {buffer[:120]!r}")
                    buffer = b""

    def run_live(self):
        """Keep one reader running for every board that is plugged in."""
        readers = {}
        waiting = False
        while True:
            ports = [port for port in list_ports.comports() if port.vid == BOARD_USB_VID]
            for port in ports:
                if port.device not in readers or not readers[port.device].is_alive():
                    readers[port.device] = threading.Thread(
                        target=self.read_board, args=(port.device, self.name_of(port)), daemon=True)
                    readers[port.device].start()
            if not ports and not waiting:
                log("no board found, waiting for it")
            waiting = not ports
            time.sleep(1)


def run_replay(hub, path):
    records = [json.loads(line) for line in path.read_text(encoding="ascii").splitlines()]
    if not records:
        sys.exit(f"{path} is empty")
    log(f"playing {path}: {len(records)} events, {records[-1]['t']:.0f} s, repeating")
    while True:
        start = time.monotonic()
        for record in records:
            time.sleep(max(0, start + record["t"] - time.monotonic()))
            hub.publish(record["data"], "recording")


def log_thread_end(args):
    if issubclass(args.exc_type, serial.SerialException):
        log(f"lost the board: {args.exc_value}")
    else:
        threading.__excepthook__(args)


def read_config():
    if not CONFIG.exists():
        log("no host/config.json, so devices and presence are off")
        return {"home_bssids": [], "router": "", "phones": [], "boards": {}}
    return json.loads(CONFIG.read_text(encoding="utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--replay", type=pathlib.Path, metavar="FILE")
    source.add_argument("--record", type=pathlib.Path, metavar="FILE")
    parser.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT, metavar="FILE",
                        help=f"Wazuh event file (default: {DEFAULT_OUT})")
    args = parser.parse_args()

    signal.signal(signal.SIGINT, lambda *_: sys.exit("stopped"))
    threading.excepthook = log_thread_end

    live = args.replay is None
    hub = Hub("live" if live else "recorded")
    Handler.hub = hub
    server = Server((HTTP_HOST, HTTP_PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Thread(target=hub.send_status_forever, daemon=True).start()
    log(f"live view: http://{HTTP_HOST}:{HTTP_PORT}")

    if live:
        log(f"Wazuh events: {args.out}")
        recorder = Recorder(args.record) if args.record is not None else None
        config = read_config()
        people = presence.Presence(config["router"], config["phones"])
        people.start()
        known_devices = devices.Devices(devices.KNOWN, config["home_bssids"])
        log(f"unknown devices: {known_devices.describe()}")
        Bridge(hub, EventFile(args.out, ROTATE_BYTES), recorder, people, known_devices, config["boards"]).run_live()
    else:
        run_replay(hub, args.replay)


if __name__ == "__main__":
    main()
