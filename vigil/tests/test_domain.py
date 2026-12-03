import unittest
from datetime import datetime, timezone

from vigil.core.events import build_zone_entry_event
from vigil.core.rules import ScheduleWindow, TrackObservation, WeeklySchedule, ZoneRule, ZoneRuleEngine
from vigil.core.zones import point_in_polygon, validate_polygon

UTC = timezone.utc
SQUARE = ((0.1, 0.1), (0.9, 0.1), (0.9, 0.9), (0.1, 0.9))


class ZoneTests(unittest.TestCase):
    def test_normalized_polygon_and_boundary(self):
        poly = validate_polygon([*SQUARE, SQUARE[0]])
        self.assertEqual(len(poly), 4)
        self.assertTrue(point_in_polygon((0.1, 0.5), poly))
        self.assertFalse(point_in_polygon((0.05, 0.5), poly))

    def test_rejects_bad_polygons(self):
        with self.assertRaises(ValueError):
            validate_polygon([(0, 0), (1, 1), (2, 0)])
        with self.assertRaises(ValueError):
            validate_polygon([(0, 0), (1, 1), (0, 1), (1, 0)])
        with self.assertRaises(ValueError):
            validate_polygon([(0, 0), (1, 0)])


class ScheduleTests(unittest.TestCase):
    def test_weekday_and_overnight_permitted_windows(self):
        schedule = WeeklySchedule("UTC", (
            ScheduleWindow("mon", "09:00", "17:00"),
            ScheduleWindow("fri", "22:00", "02:00"),
        ))
        self.assertTrue(schedule.is_permitted(datetime(2026, 11, 30, 10, tzinfo=UTC)))
        self.assertFalse(schedule.is_permitted(datetime(2026, 11, 30, 8, 59, tzinfo=UTC)))
        self.assertTrue(schedule.is_permitted(datetime(2026, 11, 28, 1, tzinfo=UTC)))
        self.assertFalse(schedule.is_permitted(datetime(2026, 11, 28, 3, tzinfo=UTC)))


class RuleEngineTests(unittest.TestCase):
    def setUp(self):
        self.rule = ZoneRule("tenant-1", "site-1", "camera-1", "zone-1", "rule-1",
                             SQUARE, dwell_seconds=1, cooldown_seconds=60,
                             minimum_track_observations=3)
        self.engine = ZoneRuleEngine()

    def obs(self, seconds, **kwargs):
        return TrackObservation("track-temporary-1", "person", .87, (.5, .5),
                                datetime.fromtimestamp(seconds, UTC), **kwargs)

    def test_emits_after_dwell_and_minimum_observations_only_once(self):
        self.assertIsNone(self.engine.evaluate(self.rule, self.obs(100)))
        self.assertIsNone(self.engine.evaluate(self.rule, self.obs(100.5)))
        event = self.engine.evaluate(self.rule, self.obs(101.1))
        self.assertEqual(event["event_type"], "restricted_zone_entry")
        self.assertEqual(event["object"]["class"], "person")
        self.assertIn("confidence 0.87", event["reason"])
        self.assertIsNone(self.engine.evaluate(self.rule, self.obs(102)))

    def test_gap_resets_dwell_and_class_filter_applies(self):
        self.assertIsNone(self.engine.evaluate(self.rule, self.obs(100)))
        self.assertIsNone(self.engine.evaluate(self.rule, self.obs(104)))
        self.assertIsNone(self.engine.evaluate(self.rule, self.obs(104.5)))
        self.assertIsNotNone(self.engine.evaluate(self.rule, self.obs(105)))
        vehicle = TrackObservation("vehicle", "car", .9, (.5, .5), datetime.fromtimestamp(106, UTC))
        self.assertIsNone(self.engine.evaluate(self.rule, vehicle))

    def test_outside_hours_only_fires_outside_schedule(self):
        schedule = WeeklySchedule("UTC", (ScheduleWindow("mon", "09:00", "17:00"),))
        rule = ZoneRule("t", "s", "c", "z", "r", SQUARE, mode="restricted_outside_hours",
                        schedule=schedule, dwell_seconds=0, minimum_track_observations=1)
        engine = ZoneRuleEngine()
        inside = TrackObservation("day", "person", .9, (.5, .5), datetime(2026, 11, 30, 10, tzinfo=UTC))
        outside = TrackObservation("night", "person", .9, (.5, .5), datetime(2026, 11, 30, 20, tzinfo=UTC))
        self.assertIsNone(engine.evaluate(rule, inside))
        self.assertIsNotNone(engine.evaluate(rule, outside))

    def test_event_requires_tenant_and_rejects_remote_evidence_url(self):
        with self.assertRaises(ValueError):
            build_zone_entry_event(tenant_id="", site_id="s", camera_id="c", zone_id="z", rule_id="r",
                                   object_class="person", track_id="t", confidence=.8, reason="test")
        with self.assertRaises(ValueError):
            build_zone_entry_event(tenant_id="t", site_id="s", camera_id="c", zone_id="z", rule_id="r",
                                   object_class="person", track_id="t", confidence=.8, reason="test",
                                   evidence={"clip_key": "https://example.invalid/clip.mp4"})


if __name__ == "__main__":
    unittest.main()
