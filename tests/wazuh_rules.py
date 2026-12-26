"""Loads the finished rules into a real Wazuh in Docker and checks which alert each event raises.

  python tests/wazuh_rules.py RULES_FILE

Make RULES_FILE with scripts/install-wazuh.ps1 -RenderOnly, using host/config.example.json as the
config. It starts its own Wazuh container and removes it at the end. Your own Wazuh is not touched.
"""
import atexit
import json
import pathlib
import re
import subprocess
import sys
import time

IMAGE = "wazuh/wazuh-manager:4.14.10"
CONTAINER = "rfsiem-rules-test"
REMOTE_RULES = "/var/ossec/etc/rules/rf_siem_rules.xml"
START_LIMIT_S = 180
ALERT = re.compile(r"^\tid: '(\d+)'\n\tlevel: '(\d+)'", re.MULTILINE)

CONFIG = json.loads((pathlib.Path(__file__).parent.parent / "host" / "config.example.json").read_text("utf-8"))
HOME = CONFIG["home_ssid"]
HOME_AP, SECOND_AP = CONFIG["home_bssids"]
STRANGER, OTHER = "02:00:00:00:00:66", "02:00:00:00:00:77"


def event(kind, **fields):
    return {"sensor": "esp32c3-rf", "event": kind, **fields, "board": "hall"}


def deauth(kind, count, bssid):
    return event(kind, bssid=bssid, src=bssid, dst="ff:ff:ff:ff:ff:ff", reason=7, count=count,
                 window_ms=200, rssi=-50, ch=6)


def beacon(ssid, bssid, enc=True):
    return event("beacon", bssid=bssid, ssid=ssid, hidden=ssid == "", enc=enc, rssi=-50, ch=6)


def device(joined):
    return event("device", mac=OTHER, bssid=HOME_AP, joined=joined, rssi=-50, ch=6, private_mac=True)


def motion(state, home):
    return event("motion", state=state, score=0.9, threshold=0.3, home=home)


def heartbeat(mode):
    return event("heartbeat", mode=mode, uptime_s=60, dropped=0)


# name, event, expected rule and level. The order matters: the third burst on one access point is the attack.
CASES = [
    ("sniffer alive", heartbeat("sniffer"), "100501", "3"),
    ("motion sensor alive", heartbeat("motion"), "100502", "3"),
    ("single deauth", deauth("deauth", 1, STRANGER), "100520", "3"),
    ("nine frames are not a burst", deauth("disassoc", 9, STRANGER), "100520", "3"),
    ("burst 1", deauth("deauth", 10, STRANGER), "100521", "8"),
    ("burst on another access point", deauth("disassoc", 25, OTHER), "100521", "8"),
    ("burst 2", deauth("deauth", 30, STRANGER), "100521", "8"),
    ("burst 3 is an attack", deauth("deauth", 125, STRANGER), "100522", "12"),
    ("own access point", beacon(HOME, HOME_AP), "100510", "0"),
    ("own second access point", beacon(HOME, SECOND_AP), "100510", "0"),
    ("home name, unknown access point", beacon(HOME, STRANGER), "100512", "12"),
    ("home name, no encryption", beacon(HOME, STRANGER, enc=False), "100511", "12"),
    ("own access point, no encryption", beacon(HOME, HOME_AP, enc=False), "100511", "12"),
    ("longer name", beacon(HOME + "0", STRANGER), "100510", "0"),
    ("name with something before it", beacon("x" + HOME, STRANGER), "100510", "0"),
    ("hidden network", beacon("", STRANGER), "100510", "0"),
    ("unknown device joined", device(True), "100531", "10"),
    ("unknown device trying", device(False), "100532", "5"),
    ("movement, nobody home", motion("motion", "away"), "100541", "10"),
    ("movement, someone home", motion("motion", "home"), "100542", "3"),
    ("movement, presence unknown", motion("motion", "unknown"), "100542", "3"),
    ("no movement", motion("idle", "away"), "100540", "0"),
    ("sensor not ready", motion("unavailable", "away"), "100540", "0"),
]


def docker(*args, **options):
    return subprocess.run(["docker", *args], capture_output=True, text=True, encoding="utf-8", **options)


def must(result, what):
    if result.returncode != 0:
        sys.exit(f"FAILED: {what}\n{result.stdout}{result.stderr}")


def ask_wazuh(events):
    """Return what Wazuh says about each event, one text per event."""
    lines = "".join(json.dumps(e) + "\n" for e in events)
    result = docker("exec", "-i", CONTAINER, "/var/ossec/bin/wazuh-logtest", input=lines)
    return (result.stdout + result.stderr).split("**Phase 1:")[1:]


def wait_until_ready():
    end = time.monotonic() + START_LIMIT_S
    while not ask_wazuh([heartbeat("sniffer")]):
        if time.monotonic() > end:
            sys.exit(f"FAILED: Wazuh did not start in {START_LIMIT_S} s\n{docker('logs', '--tail', '30', CONTAINER).stdout}")
        time.sleep(2)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    must(docker("run", "--rm", "-d", "--name", CONTAINER, IMAGE), "could not start the test container")
    atexit.register(docker, "rm", "-f", "-v", CONTAINER)
    wait_until_ready()

    must(docker("cp", sys.argv[1], f"{CONTAINER}:{REMOTE_RULES}"), "could not copy the rules")
    must(docker("exec", CONTAINER, "sh", "-c", f"chown wazuh:wazuh {REMOTE_RULES} && chmod 660 {REMOTE_RULES}"),
         "could not set the owner of the rules")
    must(docker("exec", CONTAINER, "/var/ossec/bin/wazuh-analysisd", "-t"), "Wazuh does not accept the rules")

    answers = ask_wazuh([case[1] for case in CASES])
    if len(answers) != len(CASES):
        sys.exit(f"FAILED: {len(CASES)} events sent, {len(answers)} answers")
    failed = 0
    for (name, _, rule, level), answer in zip(CASES, answers):
        found = ALERT.search(answer)
        got = found.groups() if found else ("none", "none")
        ok = got == (rule, level)
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {name:<34} expected {rule} level {level:<2}  got {got[0]} level {got[1]}")
    if failed:
        sys.exit(f"{failed} of {len(CASES)} checks failed.")
    print(f"All {len(CASES)} checks passed.")


if __name__ == "__main__":
    main()
