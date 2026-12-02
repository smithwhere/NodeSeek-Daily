from datetime import datetime, timezone
import io
import json
import os
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

import schedule_guard


NOW = datetime(2026, 12, 2, 7, 42, tzinfo=timezone.utc)
BACKUP = {"id": 20, "display_title": "NodeSeek 15:00 补跑检查"}


class ScheduleGuardTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            "GITHUB_API_URL": "https://api.github.com",
            "GITHUB_REPOSITORY": "owner/example",
            "GITHUB_REF_NAME": "main",
            "GITHUB_RUN_ID": "20",
            "GITHUB_TOKEN": "test-token",
        })
        self.addCleanup(env.stop)
        env.start()

    def test_missing_primary_allows_backup(self):
        with self.history([BACKUP, dict(BACKUP, id=19)]) as api:
            self.assertTrue(schedule_guard.should_run_backup(NOW))
        query = parse_qs(api.call_args.args[0].full_url.split("?", 1)[1])
        self.assertEqual(query["created"], [">=2026-12-01T16:00:00Z"])
        self.assertEqual(query["event"], ["schedule"])
        self.assertEqual(query["branch"], ["main"])

    def test_any_primary_run_counts_even_if_late_failed_or_queued(self):
        for status, conclusion in (("completed", "failure"), ("queued", None),
                                   ("completed", "cancelled"), ("completed", "success")):
            with self.subTest(status=status, conclusion=conclusion):
                primary = {
                    "id": 21,
                    "display_title": "NodeSeek 自动签到和随机评论",
                    "created_at": "2026-12-02T07:30:00Z",
                    "status": status,
                    "conclusion": conclusion,
                }
                with self.history([primary, BACKUP]):
                    self.assertFalse(schedule_guard.should_run_backup(NOW))

    def test_delayed_backup_in_next_morning_is_skipped(self):
        morning = datetime(2026, 12, 2, 16, 1, tzinfo=timezone.utc)
        with patch.object(schedule_guard, "urlopen") as api:
            self.assertFalse(schedule_guard.should_run_backup(morning))
        api.assert_not_called()

    def test_incomplete_history_cannot_authorize_backup(self):
        with self.history([BACKUP], total_count=2):
            with self.assertRaises(RuntimeError):
                schedule_guard.should_run_backup(NOW)

    def test_current_backup_must_be_visible_in_history(self):
        with self.history([]):
            with self.assertRaises(RuntimeError):
                schedule_guard.should_run_backup(NOW)

    def history(self, runs, total_count=None):
        if total_count is None:
            total_count = len(runs)
        data = json.dumps({"total_count": total_count, "workflow_runs": runs})
        return patch.object(schedule_guard, "urlopen", return_value=io.StringIO(data))
