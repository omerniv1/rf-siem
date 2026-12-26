"""Measures how good the movement sensing is in a real room, and writes the result in a table.

The board must have the movement firmware. Close the bridge first, only one program can use the board.

  py host/benchmark.py empty                  nobody in the room, 30 minutes: counts false alarms
  py host/benchmark.py pet                    only the pet in the room, 30 minutes
  py host/benchmark.py walk                   tells you 20 times when to walk: counts what it noticed
  py host/benchmark.py empty --minutes 10     shorter
  py host/benchmark.py walk --rounds 5

Every run adds a line to docs/RESULTS.md, also a bad one. The recording goes to captures/, which Git
ignores, because it shows when people move in your home.
"""
import argparse
import pathlib
import sys
import time

import serial
from serial.tools import list_ports

import bridge

REPO = pathlib.Path(__file__).parent.parent
RESULTS = REPO / "docs" / "RESULTS.md"
CAPTURES = REPO / "captures"
WALK_S = 10            # time to walk through the room once
REST_S = 20            # then stand still outside
LEAVE_S = 30           # time to leave the room before the measurement starts
QUIET_LIMIT_S = 120    # a round starts only when the sensor is quiet again
READY_LIMIT_S = 90
SILENCE_LIMIT_S = 10   # the board sends 2 samples per second
HEADER = ("# Results\n\nMeasured on a real board with `host/benchmark.py`.\n\n"
          "| Date | Test | Length | Result | Time showing movement | Threshold |\n"
          "|---|---|---|---|---|---|\n")


def stop(problem):
    sys.exit(f"STOPPED, nothing was written: {problem}")


class Session:
    """The samples of one measurement: (time, state)."""

    def __init__(self):
        self.samples = []
        self.threshold = None

    def add(self, now, event):
        self.samples.append((now, event["state"]))
        self.threshold = event["threshold"]

    def starts(self):
        """How often it changed to movement. Already moving at the first sample counts too."""
        states = [state for _, state in self.samples if state != "unavailable"]
        return sum(state == "motion" and (i == 0 or states[i - 1] != "motion") for i, state in enumerate(states))

    def share(self, state):
        return sum(s == state for _, s in self.samples) / len(self.samples)

    def saw_motion(self, start, end):
        return any(start <= t < end and state == "motion" for t, state in self.samples)


class Board:
    """Reads movement samples from the board and records them."""

    def __init__(self, port, recorder):
        self.port = port
        self.recorder = recorder
        self.last = time.monotonic()

    def next_sample(self):
        while True:
            line = self.port.readline()
            now = time.monotonic()
            if now - self.last > SILENCE_LIMIT_S:
                stop("no movement data from the board. Does it have the movement firmware?")
            if not (line.endswith(b"\n") and line.startswith(b"{")):    # a half line, or an INFO line
                continue
            event = bridge.parse_line(line)
            if event is not None and event["event"] in bridge.RECORDED:
                self.recorder.write(event)
                if event["event"] == "motion_sample":
                    self.last = now
                    return now, event

    def read_for(self, seconds, session):
        """Add the samples of this many seconds to the session. Return the start and end time."""
        start = time.monotonic()
        while time.monotonic() < start + seconds:
            session.add(*self.next_sample())
        return start, start + seconds

    def wait_for(self, states, limit_s, problem):
        end = time.monotonic() + limit_s
        while self.next_sample()[1]["state"] not in states:
            if time.monotonic() > end:
                stop(problem)


def table_line(date, test, length, result, session):
    return f"| {date} | {test} | {length} | {result} | {session.share('motion'):.0%} | {session.threshold:.3f} |\n"


def save_result(path, line):
    if not path.exists():
        path.write_text(HEADER, encoding="utf-8")
    with open(path, "a", encoding="utf-8") as file:
        file.write(line)


def measure_quiet(board, session, minutes):
    """Empty room or pet: everything it notices is a false alarm."""
    print(f"Leave the room now. It starts in {LEAVE_S} seconds and takes {minutes:g} minutes.")
    board.read_for(LEAVE_S, Session())
    print("Started.")
    board.read_for(minutes * 60, session)
    return f"{minutes:g} min", f"{session.starts()} false alarms"


def measure_walks(board, session, rounds):
    print("Stand still outside the area between the board and the access point. A beep means: walk through once.")
    board.read_for(REST_S, Session())
    noticed = 0
    for number in range(1, rounds + 1):
        # Without this, movement left over from the last round would count as noticed.
        board.wait_for({"idle"}, QUIET_LIMIT_S, "the sensor does not become quiet, so walks cannot be counted")
        print(f"{number}/{rounds}  WALK\a", flush=True)
        start, end = board.read_for(WALK_S, session)
        saw = session.saw_motion(start, end)
        noticed += saw
        print(f"       {'noticed' if saw else 'MISSED'}. Stand still.", flush=True)
        if number < rounds:
            board.read_for(REST_S, session)
    return f"{rounds} walks", f"{noticed} of {rounds} noticed"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("test", choices=["empty", "pet", "walk"])
    parser.add_argument("--minutes", type=float, default=30)
    parser.add_argument("--rounds", type=int, default=20)
    parser.add_argument("--results", type=pathlib.Path, default=RESULTS, metavar="FILE")
    args = parser.parse_args()
    if args.minutes <= 0 or args.rounds <= 0:
        sys.exit("--minutes and --rounds must be more than 0")

    ports = [port.device for port in list_ports.comports() if port.vid == bridge.BOARD_USB_VID]
    if len(ports) != 1:
        sys.exit(f"FAILED: expected 1 board, found {len(ports)}. Plug in one board only.")
    CAPTURES.mkdir(exist_ok=True)
    recording = CAPTURES / f"{time.strftime('%Y%m%d-%H%M%S')}-{args.test}.jsonl"
    session = Session()
    port = serial.Serial(baudrate=115200, timeout=1)
    port.port = ports[0]
    port.dtr = False    # both low, so opening the port does not reset the board
    port.rts = False
    with port:
        board = Board(port, bridge.Recorder(recording))
        board.wait_for({"idle", "motion"}, READY_LIMIT_S, "the sensor is not ready. Is the WiFi on?")
        if args.test == "walk":
            length, result = measure_walks(board, session, args.rounds)
        else:
            length, result = measure_quiet(board, session, args.minutes)
    if session.share("unavailable") > 0:
        result += f", sensor not ready {session.share('unavailable'):.0%} of the time"
    line = table_line(time.strftime("%Y-%m-%d"), args.test, length, result, session)
    save_result(args.results, line)
    print(f"{line}Saved in {args.results}\nRecording: {recording}")


if __name__ == "__main__":
    main()
