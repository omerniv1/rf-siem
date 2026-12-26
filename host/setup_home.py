"""Finds the home access points with the board, then writes the private files for this home.

scripts/setup.ps1 runs this. The board must have the sniffer firmware.

  py host/setup_home.py --router 192.168.1.1

Writes, all ignored by Git: host/config.json, host/known_devices.json and
firmware/motion/arduino_secrets.h. The Wi-Fi password is typed into a hidden prompt here and
goes only into arduino_secrets.h.
"""
import argparse
import getpass
import ipaddress
import json
import pathlib
import sys
import time

import serial
from serial.tools import list_ports

import bridge
import devices

REPO = pathlib.Path(__file__).parent.parent
SCAN_S = 65          # the board repeats each network every 30 s
LEARN_DAYS = 7


def scan(port, seconds):
    """Return every beacon event the sniffer reports in this time."""
    beacons = []
    board = serial.Serial(baudrate=115200, timeout=1)
    board.port = port
    board.dtr = False    # both low, so opening the port does not reset the board
    board.rts = False
    with board:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            line = board.readline()
            if line.endswith(b"\n") and line.startswith(b"{"):    # skip a half line at the start
                event = bridge.parse_line(line)
                if event is not None and event["event"] == "beacon":
                    beacons.append(event)
    return beacons


def access_points(beacons, ssid):
    """Return the access points that send this network name, strongest first."""
    best = {}
    for beacon in beacons:
        bssid = beacon["bssid"]
        if beacon["ssid"] == ssid and (bssid not in best or beacon["rssi"] > best[bssid]["rssi"]):
            best[bssid] = beacon
    return sorted(best.values(), key=lambda beacon: beacon["rssi"], reverse=True)


def c_string(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def secrets_text(ssid, password, access_point):
    bssid = ", ".join(f"0x{part.upper()}" for part in access_point["bssid"].split(":"))
    return ("// Private. Git ignores this file. Written by host/setup_home.py.\n"
            f"#define SECRET_SSID     {c_string(ssid)}\n"
            f"#define SECRET_PASSWORD {c_string(password)}\n\n"
            "// The nearest 2.4 GHz access point and its channel.\n"
            f"#define SECRET_BSSID    {{{bssid}}}\n"
            f"#define SECRET_CHANNEL  {access_point['ch']}\n")


def password_problem(password):
    if not 8 <= len(password) <= 63:
        return "A Wi-Fi password has 8 to 63 characters."
    if not all(" " <= letter <= "~" for letter in password):
        return "Use only English letters, digits and symbols."
    return None


def ask_password():
    while True:
        password = getpass.getpass("Wi-Fi password (nothing shows while you type): ")
        problem = password_problem(password)
        if problem is None and password != getpass.getpass("The same password again: "):
            problem = "The two passwords are different."
        if problem is None:
            return password
        print(problem)


def write_files(repo, ssid, password, points, router, now):
    """Write the three private files. The old config and device list are kept as *.old.json."""
    config_file = repo / "host" / "config.json"
    known_file = repo / "host" / "known_devices.json"
    boards = {}
    if config_file.exists():
        boards = json.loads(config_file.read_text(encoding="utf-8"))["boards"]    # board names stay true after a move
    for file in (config_file, known_file):
        if file.exists():
            file.replace(file.with_name(file.stem + ".old.json"))
    config = {"home_ssid": ssid, "home_bssids": [point["bssid"] for point in points], "router": router,
              "phones": [], "boards": boards}
    config_file.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    devices.learn(known_file, LEARN_DAYS, now)
    secrets = repo / "firmware" / "motion" / "arduino_secrets.h"
    secrets.write_text(secrets_text(ssid, password, points[0]), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--router", required=True, type=ipaddress.IPv4Address, help="the router's address")
    args = parser.parse_args()

    ports = [port.device for port in list_ports.comports() if port.vid == bridge.BOARD_USB_VID]
    if len(ports) != 1:
        sys.exit(f"FAILED: expected 1 board, found {len(ports)}. Plug in one board only.")
    ssid = input("Wi-Fi name, exactly as your phone shows it: ")
    print(f"Listening for {SCAN_S} seconds...")
    beacons = scan(ports[0], SCAN_S)
    if not beacons:
        sys.exit("FAILED: the board heard no networks. Does it have the sniffer firmware?")
    points = access_points(beacons, ssid)
    if not points:
        sys.exit(f"FAILED: no 2.4 GHz network called {ssid!r}. Check the spelling and capital letters.")
    if not all(point["enc"] for point in points):
        sys.exit("FAILED: an access point sends this name without a password. That may be a fake one.")
    for point in points:
        print(f"  {point['bssid']}  channel {point['ch']}  signal {point['rssi']} dBm")
    print("Compare the number of access points with your router app. A strange one could be a fake.")
    if input(f"Are these {len(points)} access points all yours? Type yes: ").strip().lower() != "yes":
        sys.exit("Stopped. Nothing was changed.")
    write_files(REPO, ssid, ask_password(), points, str(args.router), time.time())
    print(f"Saved. Devices that join in the next {LEARN_DAYS} days will be trusted.")


if __name__ == "__main__":
    main()
