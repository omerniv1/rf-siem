"""Tests of the bridge and its helpers with made-up data. No board, network or Wazuh needed.

  py -m unittest discover tests
"""
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

HOST = pathlib.Path(__file__).parent.parent / "host"
sys.path.insert(0, str(HOST))
import benchmark
import bridge
import devices
import presence
import setup_home

HOME_AP, OTHER_AP = "02:00:00:00:00:01", "02:00:00:00:00:99"
PHONE, STRANGER = "02:00:00:00:00:10", "00:00:5e:00:53:01"
SENSOR = {"sensor": "esp32c3-rf"}
CHANNEL = {**SENSOR, "event": "channel", "sweep": 1, "ch": 3, "frames": 2, "bytes": 9, "rssi_max": -40, "deauth": 0}
BEACON = {**SENSOR, "event": "beacon", "bssid": HOME_AP, "ssid": "x", "hidden": False, "enc": True, "rssi": -4, "ch": 3}
SAMPLE = {**SENSOR, "event": "motion_sample", "score": 1, "threshold": 0.3, "state": "idle"}
MOTION = {**SAMPLE, "event": "motion", "state": "motion"}


def device(mac=STRANGER, bssid=HOME_AP, joined=True):
    return {**SENSOR, "event": "device", "mac": mac, "bssid": bssid, "joined": joined, "rssi": -50, "ch": 3}


class TempFolder(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)
        self.time = 1_800_000_000

    def make_devices(self, learn_days=None):
        path = self.folder / "known.json"
        if learn_days is not None:
            devices.learn(path, learn_days, self.time)
        return devices.Devices(path, [HOME_AP.upper()], lambda: self.time)


class ParseTest(unittest.TestCase):
    def test_accepts_every_event(self):
        for event in (CHANNEL, BEACON, SAMPLE, MOTION, device()):
            self.assertEqual(bridge.parse_line(json.dumps(event).encode()), event)

    def test_rejects_broken_lines(self):
        bad = [b"", b"WARN: channel 12 refused", b'{"sensor":"esp', b"[1]", b"null", b"\xff\xfe",
               json.dumps(SAMPLE).replace('"score": 1', '"score": NaN').encode()]
        for change in ({"ch": 14}, {"ch": True}, {"extra": 1}, {"event": ["x"]}, {"sensor": "other"}):
            bad.append(json.dumps({**CHANNEL, **change}).encode())
        for change in ({"mac": "zz"}, {"bssid": ""}, {"joined": 1}, {"mac": STRANGER + "\n"}):
            bad.append(json.dumps({**device(), **change}).encode())
        for line in bad:
            self.assertIsNone(bridge.parse_line(line), line)


class DevicesTest(TempFolder):
    def test_silent_until_set_up(self):
        self.assertFalse(self.make_devices().is_news(device()))

    def test_learns_then_reports_only_strangers(self):
        d = self.make_devices(learn_days=7)
        self.assertFalse(d.is_news(device(PHONE)))
        self.time += 7 * 86400 + 1
        self.assertFalse(d.is_news(device(PHONE)))
        self.assertTrue(d.is_news(device(STRANGER)))

    def test_never_learns_neighbours_or_failed_attempts(self):
        d = self.make_devices(learn_days=7)
        d.is_news(device(STRANGER, bssid=OTHER_AP))
        d.is_news(device(STRANGER, joined=False))
        self.assertEqual(devices.load(d.path)["devices"], {})

    def test_neighbours_are_never_reported(self):
        d = self.make_devices(learn_days=1)
        self.time += 86401
        self.assertFalse(d.is_news(device(bssid=OTHER_AP)))

    def test_repeats_once_an_hour_and_joining_is_new(self):
        d = self.make_devices(learn_days=1)
        self.time += 86401
        self.assertTrue(d.is_news(device(joined=False)))
        self.assertTrue(d.is_news(device(joined=True)))
        self.time += 3599
        self.assertFalse(d.is_news(device(joined=True)))
        self.time += 1
        self.assertTrue(d.is_news(device(joined=True)))

    def test_flood_is_limited(self):
        d = self.make_devices(learn_days=1)
        self.time += 86401
        sent = sum(d.is_news(device(f"02:00:00:00:01:{n:02x}")) for n in range(200))
        self.assertEqual(sent, devices.MAX_REPORTS_PER_HOUR)
        self.time += 3600
        self.assertTrue(d.is_news(device()))

    def test_notices_a_changed_list(self):
        d = self.make_devices(learn_days=1)
        self.time += 86401
        known = devices.load(d.path)
        known["devices"][STRANGER] = "new TV"
        devices.save(d.path, known)
        self.assertFalse(d.is_news(device()))

    def test_private_addresses(self):
        self.assertTrue(devices.is_private(PHONE))
        self.assertFalse(devices.is_private(STRANGER))


class BridgeTest(TempFolder):
    def make_bridge(self, rotate_bytes=10**6):
        known = self.make_devices(learn_days=1)
        self.time += 86401
        self.out = self.folder / "sub" / "events.json"
        events = bridge.EventFile(self.out, rotate_bytes)
        recorder = bridge.Recorder(self.folder / "rec.jsonl")
        self.addCleanup(events.file.close)
        self.addCleanup(recorder.file.close)
        self.hub = bridge.Hub("live")
        return bridge.Bridge(self.hub, events, recorder, presence.Presence("", []), known, {"AA": "hall"})

    def written(self):
        return [json.loads(line) for line in self.out.read_text().splitlines()]

    def test_what_reaches_wazuh_and_recordings(self):
        b = self.make_bridge()
        for event in (CHANNEL, BEACON, SAMPLE, MOTION, device(), device(), device(bssid=OTHER_AP)):
            b.handle(dict(event), "hall")
        out = self.written()
        self.assertEqual([e["event"] for e in out], ["beacon", "motion", "device"])
        self.assertEqual({e["board"] for e in out}, {"hall"})
        self.assertEqual(out[1]["home"], "unknown")
        self.assertIs(out[2]["private_mac"], False)
        recorded = (self.folder / "rec.jsonl").read_text()
        for private in ("hall", "bssid", "mac", "ssid"):
            self.assertNotIn(private, recorded)

    def test_rotation_keeps_every_line(self):
        b = self.make_bridge(rotate_bytes=400)
        for _ in range(5):
            b.handle(dict(BEACON), "hall")
        old = (self.out.parent / "events.json.1").read_text().splitlines()
        self.assertEqual(len(old) + len(self.written()), 5)

    def test_two_boards_show_two_panels(self):
        b = self.make_bridge()
        b.handle(dict(CHANNEL), "one")
        b.handle(dict(SAMPLE), "two")
        self.assertEqual(self.hub.status()[1]["sensors"], {"sniffer": True, "motion": True})

    def test_second_board_of_a_kind_stays_off_the_page_but_reaches_wazuh(self):
        b = self.make_bridge()
        b.handle(dict(CHANNEL), "one")
        b.handle(dict(CHANNEL), "two")
        self.assertEqual(len(self.hub.history["channel"]), 1)
        b.handle(dict(BEACON), "two")
        self.assertEqual(self.written()[0]["board"], "two")
        self.hub.shown["sniffer"] = ("one", self.hub.shown["sniffer"][1] - 60)    # "one" went silent
        b.handle(dict(CHANNEL), "two")
        self.assertEqual(self.hub.shown["sniffer"][0], "two")

    def test_board_with_new_firmware_leaves_its_old_panel(self):
        b = self.make_bridge()
        b.handle(dict(CHANNEL), "one")
        b.handle(dict(SAMPLE), "one")
        self.assertEqual(self.hub.status()[1]["sensors"], {"motion": True})

    def test_demo_recording_shows_both_panels(self):
        hub = bridge.Hub("recorded")
        for line in (HOST.parent / "samples" / "demo.jsonl").read_text(encoding="ascii").splitlines():
            event = json.loads(line)["data"]
            home = {"home": event.pop("home")} if "home" in event else {}
            self.assertIsNone(bridge.problem_with(event))
            hub.publish({**event, **home}, "recording")
        self.assertEqual(set(hub.status()[1]["sensors"]), {"sniffer", "motion"})

    def test_board_names(self):
        b = self.make_bridge()
        port = type("Port", (), {"serial_number": "AA", "device": "COM9"})
        self.assertEqual(b.name_of(port), "hall")
        port.serial_number = None
        self.assertEqual(b.name_of(port), "COM9")


class PresenceTest(unittest.TestCase):
    def setUp(self):
        self.up = {"10.0.0.1"}
        self.p = presence.Presence("10.0.0.1", ["10.0.0.2", "10.0.0.3"], lambda address: address in self.up)

    def rounds(self, count):
        for _ in range(count):
            self.p.check_once()
        return self.p.state

    def test_away_only_after_a_full_window(self):
        self.assertEqual(self.rounds(29), "unknown")
        self.assertEqual(self.rounds(1), "away")
        self.up.add("10.0.0.3")
        self.assertEqual(self.rounds(1), "home")
        self.up.discard("10.0.0.3")
        self.assertEqual(self.rounds(29), "home")
        self.assertEqual(self.rounds(1), "away")

    def test_pc_offline_is_unknown(self):
        self.rounds(30)
        self.up.clear()
        self.assertEqual(self.rounds(1), "unknown")

    def test_typing_mistake_is_refused(self):
        with self.assertRaises(ValueError):
            presence.Presence("10.0.0.1", ["10.0.0.2 -t"])


class PretendBoard:
    """A serial port that sends two samples per second on its own clock."""

    def __init__(self, state_at):
        self.now = 0.0
        self.state_at = state_at    # time -> state, or None for silence

    def readline(self):
        self.now += 0.5
        state = self.state_at(self.now)
        return b"" if state is None else json.dumps({**SAMPLE, "state": state}).encode() + b"\n"


class BenchmarkTest(TempFolder):
    def run_with(self, state_at, measure, amount):
        port = PretendBoard(state_at)
        recorder = bridge.Recorder(self.folder / "rec.jsonl")
        self.addCleanup(recorder.file.close)
        self.session = benchmark.Session()
        with mock.patch.object(benchmark.time, "monotonic", lambda: port.now), mock.patch("builtins.print"):
            return measure(benchmark.Board(port, recorder), self.session, amount)

    def test_counts_false_alarms_after_you_left(self):
        moving = [(5, 10), (60, 65), (70, 71)]    # the first one is you, leaving the room
        state_at = lambda t: "motion" if any(a <= t < b for a, b in moving) else "idle"
        self.assertEqual(self.run_with(state_at, benchmark.measure_quiet, 2), ("2 min", "2 false alarms"))
        self.assertAlmostEqual(self.session.share("motion"), 6 / 120, places=2)

    def test_missed_walks_are_counted_as_missed(self):
        # Walks start at about 20 s and then every 30 s. This one notices only the first and the third.
        state_at = lambda t: "motion" if 23 <= t < 28 or 83 <= t < 88 else "idle"
        self.assertEqual(self.run_with(state_at, benchmark.measure_walks, 4), ("4 walks", "2 of 4 noticed"))

    def test_movement_between_walks_is_not_a_noticed_walk(self):
        state_at = lambda t: "motion" if 35 <= t < 45 else "idle"
        self.assertEqual(self.run_with(state_at, benchmark.measure_walks, 2), ("2 walks", "0 of 2 noticed"))

    def test_stops_when_it_cannot_measure(self):
        for state_at in (lambda t: "motion", lambda t: None if t > 25 else "idle"):
            with self.assertRaises(SystemExit):
                self.run_with(state_at, benchmark.measure_walks, 2)

    def test_table_keeps_old_lines(self):
        self.run_with(lambda t: "idle", benchmark.measure_quiet, 1)
        path = self.folder / "RESULTS.md"
        for test in ("empty", "pet"):
            benchmark.save_result(path, benchmark.table_line("2026-12-26", test, "1 min", "0 false alarms", self.session))
        lines = path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[-2:], ["| 2026-12-26 | empty | 1 min | 0 false alarms | 0% | 0.300 |",
                                      "| 2026-12-26 | pet | 1 min | 0 false alarms | 0% | 0.300 |"])


class SetupHomeTest(TempFolder):
    def test_access_points_strongest_first(self):
        beacons = [{**BEACON, "ssid": "home", "bssid": b, "rssi": r}
                   for b, r in (("a", -80), ("b", -60), ("a", -40), ("b", -70))]
        beacons.append({**BEACON, "ssid": "Home", "bssid": "c", "rssi": -1})
        self.assertEqual([(p["bssid"], p["rssi"]) for p in setup_home.access_points(beacons, "home")],
                         [("a", -40), ("b", -60)])

    def test_password_rules(self):
        self.assertIsNone(setup_home.password_problem('a"b\\c d%e'))
        for bad in ("short", "x" * 64, "pässword1", "tab\tinside"):
            self.assertIsNotNone(setup_home.password_problem(bad), bad)

    def test_writes_files_and_keeps_the_old_ones(self):
        (self.folder / "host").mkdir()
        (self.folder / "firmware" / "motion").mkdir(parents=True)
        config = self.folder / "host" / "config.json"
        for ssid in ("old home", 'new "home"'):
            setup_home.write_files(self.folder, ssid, 'pass"w\\rd', [BEACON], "10.0.0.1", self.time)
            if ssid == "old home":
                saved = json.loads(config.read_text())
                saved["boards"] = {"AA": "hall"}
                config.write_text(json.dumps(saved))
        new = json.loads(config.read_text())
        self.assertEqual(new, {"home_ssid": 'new "home"', "home_bssids": [HOME_AP], "router": "10.0.0.1",
                               "phones": [], "boards": {"AA": "hall"}})
        self.assertEqual(json.loads((config.parent / "config.old.json").read_text())["home_ssid"], "old home")
        self.assertEqual(devices.load(config.parent / "known_devices.json")["devices"], {})
        secrets = (self.folder / "firmware" / "motion" / "arduino_secrets.h").read_text()
        self.assertIn(r'#define SECRET_PASSWORD "pass\"w\\rd"', secrets)
        self.assertIn("{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}", secrets)
        self.assertIn("#define SECRET_CHANNEL  3", secrets)
        example = json.loads((HOST / "config.example.json").read_text())
        self.assertEqual(set(new), set(example))


if __name__ == "__main__":
    unittest.main()
