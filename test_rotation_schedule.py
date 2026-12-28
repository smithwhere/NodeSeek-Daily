import unittest
from nodeseek_daily import password_refresh_due


class RotationScheduleTests(unittest.TestCase):
    def test_initial_login_due(self):
        self.assertTrue(password_refresh_due({}, "2026-11-05"))

    def test_no_refresh_after_two_days(self):
        state = {"last_password_login_date": "2026-11-05"}
        self.assertFalse(password_refresh_due(state, "2026-11-07"))

    def test_no_refresh_after_four_days(self):
        state = {"last_password_login_date": "2026-11-05"}
        self.assertFalse(password_refresh_due(state, "2026-11-09"))

    def test_password_refresh_after_five_days(self):
        state = {"last_password_login_date": "2026-11-05"}
        self.assertTrue(password_refresh_due(state, "2026-11-10"))

    def test_refresh_still_due_after_missed_run(self):
        state = {"last_password_login_date": "2026-11-05"}
        self.assertTrue(password_refresh_due(state, "2026-11-11"))

    def test_invalid_date_is_due(self):
        self.assertTrue(password_refresh_due({"last_password_login_date": "bad"}, "2026-11-15"))

    def test_year_boundary(self):
        state = {"last_password_login_date": "2026-12-30"}
        self.assertFalse(password_refresh_due(state, "2027-01-03"))
        self.assertTrue(password_refresh_due(state, "2027-01-04"))


if __name__ == "__main__":
    unittest.main()
