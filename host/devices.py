"""Which devices belong on the home Wi-Fi? Learns them, then reports the unknown ones.

  py host/devices.py learn 7                       trust every device that joins in the next 7 days
  py host/devices.py list                          show the trusted devices
  py host/devices.py trust 02:00:00:00:00:10 "TV"  trust one device, or rename it
  py host/devices.py forget 02:00:00:00:00:10      stop trusting one device

The list is in host/known_devices.json. Git ignores it. The bridge notices changes by itself.
Devices that use somebody else's access point are dropped at once and never stored.
"""
import argparse
import json
import os
import pathlib
import re
import sys
import time

KNOWN = pathlib.Path(__file__).parent / "known_devices.json"
REPEAT_S = 3600              # report the same unknown device at most this often
MAX_REPORTS_PER_HOUR = 30    # someone inventing addresses must not be able to flood Wazuh
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


def log(message):
    print(f"{time.strftime('%H:%M:%S')} {message}", file=sys.stderr, flush=True)


def is_private(mac):
    """True for the made-up addresses that phones use instead of their real one."""
    return int(mac[:2], 16) & 0x02 != 0


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path, known):
    # Write a second file and swap it in, so nobody ever reads half a list.
    new = path.with_name(path.name + ".new")
    new.write_text(json.dumps(known, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(new, path)


def learn(path, days, now):
    known = load(path) if path.exists() else {"learn_until": 0, "devices": {}}
    known["learn_until"] = now + days * 86400
    save(path, known)


class Devices:
    def __init__(self, path, home_bssids, now=time.time):
        self.path = path
        self.home_bssids = {bssid.lower() for bssid in home_bssids}
        self.now = now
        self.reported = {}       # (mac, joined) -> time of the last report
        self.full_logged = False

    def describe(self):
        if not self.home_bssids:
            return "off, no home_bssids in host/config.json"
        if not self.path.exists():
            return "off, start with: py host/devices.py learn 7"
        known = load(self.path)
        count = len(known["devices"])
        if self.now() < known["learn_until"]:
            until = time.strftime("%Y-%m-%d %H:%M", time.localtime(known["learn_until"]))
            return f"learning until {until}, {count} known"
        return f"watching, {count} known"

    def is_news(self, event):
        """True if this device event should reach Wazuh."""
        # Without a list nobody asked for this yet, so nothing is reported.
        if event["bssid"] not in self.home_bssids or not self.path.exists():
            return False
        known = load(self.path)    # read every time, because the commands above change it
        mac = event["mac"]
        if mac in known["devices"]:
            return False
        now = self.now()
        if now < known["learn_until"]:
            if event["joined"]:    # a device that only tries to join is never learned
                known["devices"][mac] = time.strftime("learned %Y-%m-%d %H:%M", time.localtime(now))
                save(self.path, known)
                log(f"devices: learned {mac}, {len(known['devices'])} known")
            return False
        return self.may_report((mac, event["joined"]), now)

    def may_report(self, key, now):
        self.reported = {k: t for k, t in self.reported.items() if now - t < REPEAT_S}
        if key in self.reported:
            return False
        if len(self.reported) >= MAX_REPORTS_PER_HOUR:
            if not self.full_logged:
                log(f"devices: {MAX_REPORTS_PER_HOUR} unknown devices in an hour, not reporting more for now")
            self.full_logged = True
            return False
        self.full_logged = False
        self.reported[key] = now
        return True


def mac_argument(text):
    mac = text.lower().replace("-", ":")
    if not MAC.fullmatch(mac):
        raise argparse.ArgumentTypeError(f"{text} is not a MAC address")
    return mac


def days_argument(text):
    if not text.isdecimal() or not 1 <= int(text) <= 60:
        raise argparse.ArgumentTypeError("use a whole number of days, 1 to 60")
    return int(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--file", type=pathlib.Path, default=KNOWN, help=argparse.SUPPRESS)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("learn").add_argument("days", type=days_argument)
    commands.add_parser("list")
    trust = commands.add_parser("trust")
    trust.add_argument("mac", type=mac_argument)
    trust.add_argument("name")
    commands.add_parser("forget").add_argument("mac", type=mac_argument)
    args = parser.parse_args()

    if args.command == "learn":
        learn(args.file, args.days, time.time())
        print(f"Learning for {args.days} days. Every device that joins your Wi-Fi in that time is trusted.")
        return
    if not args.file.exists():
        sys.exit("No list yet. Start with: py host/devices.py learn 7")
    known = load(args.file)
    if args.command == "list":
        for mac, name in sorted(known["devices"].items(), key=lambda item: item[1]):
            print(f"{mac}  {'private' if is_private(mac) else 'real   '}  {name}")
        print(f"{len(known['devices'])} trusted devices")
    elif args.command == "trust":
        known["devices"][args.mac] = args.name
        save(args.file, known)
        print(f"Trusted: {args.mac} ({args.name})")
    else:
        if args.mac not in known["devices"]:
            sys.exit(f"{args.mac} is not on the list")
        del known["devices"][args.mac]
        save(args.file, known)
        print(f"No longer trusted: {args.mac}")


if __name__ == "__main__":
    main()
