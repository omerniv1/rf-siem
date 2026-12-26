"""Is anyone home? Pings the known phones on the home Wi-Fi.

  home     a phone answered recently
  away     no phone answered for 30 rounds in a row, about 15 minutes
  unknown  not enough information: just started, no phones listed, or the router is silent

Run it alone to watch every round:  py host/presence.py
"""
import ipaddress
import json
import pathlib
import subprocess
import sys
import threading
import time

CONFIG = pathlib.Path(__file__).parent / "config.json"
ROUND_S = 30
AWAY_ROUNDS = 30


def log(message):
    print(f"{time.strftime('%H:%M:%S')} {message}", file=sys.stderr, flush=True)


def answers(address):
    """True if the device itself replied. Windows ping also reports success for
    'Destination host unreachable', so only a reply with TTL= counts."""
    result = subprocess.run(["ping", "-n", "3", "-w", "1000", address], capture_output=True,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    return b"TTL=" in result.stdout


class Presence:
    def __init__(self, router, phones, ping=answers):
        for address in [router, *phones] if phones else []:
            ipaddress.IPv4Address(address)    # stops here if the config has a typing mistake
        self.router = router
        self.phones = phones
        self.ping = ping
        self.state = "unknown"
        self.missed_rounds = 0

    def check_once(self):
        """One round. Returns the phones that answered.

        Rounds are counted, not minutes, so a PC that slept does not wake up thinking
        everyone has been away all night."""
        seen = [phone for phone in self.phones if self.ping(phone)]
        if seen:
            self.missed_rounds = 0
            state = "home"
        elif not self.ping(self.router):
            self.missed_rounds = 0
            state = "unknown"    # this PC is offline, so silence says nothing about the phones
        else:
            self.missed_rounds += 1
            state = "away" if self.missed_rounds >= AWAY_ROUNDS else self.state
        if state != self.state:
            log(f"presence: {self.state} -> {state}")
            self.state = state
        return seen

    def run_forever(self):
        while True:
            self.check_once()
            time.sleep(ROUND_S)

    def start(self):
        if not self.phones:
            log("presence: no phones in host/config.json, so it stays unknown")
            return
        threading.Thread(target=self.run_forever, daemon=True).start()


def from_config():
    if not CONFIG.exists():
        return Presence("", [])
    config = json.loads(CONFIG.read_text(encoding="utf-8"))
    return Presence(config["router"], config["phones"])


def main():
    presence = from_config()
    if not presence.phones:
        sys.exit(f"Add your phones to {CONFIG} first")
    while True:
        seen = presence.check_once()
        log(f"{presence.state}: {len(seen)} of {len(presence.phones)} phones answered, "
            f"{presence.missed_rounds} rounds missed in a row")
        time.sleep(ROUND_S)


if __name__ == "__main__":
    main()
