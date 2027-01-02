import base64
import json
import os
import unittest
from unittest.mock import patch, Mock
from cryptography.fernet import Fernet
import nodeseek_daily as app


class Tests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, {
            "COOKIE_ENCRYPTION_KEY": Fernet.generate_key().decode(),
            "GITHUB_TOKEN": "test-token", "GITHUB_REPOSITORY": "test/repo",
            "NS_COOKIE": "", "NS_COOKIE_WRITE_TOKEN": "",
        })
        self.env.start()
        self.preflight = patch.object(app, "preflight_session", return_value=None)
        self.preflight.start()
        self.recovery = patch.object(app, "attendance_with_recovery", side_effect=lambda session: app.attendance(session))
        self.recovery.start()

    def tearDown(self):
        self.recovery.stop()
        self.preflight.stop()
        self.env.stop()

    def test_encrypted_write_and_read(self):
        store = app.StateStore()
        state = {"cookies": [{"name": "session", "value": "private-value"}]}
        put = Mock(status_code=201)
        put.json.return_value = {"content": {"sha": "new-sha"}}
        with patch.object(app.requests, "put", return_value=put) as request:
            store.save(state)
        data = request.call_args.kwargs["json"]
        encrypted = base64.b64decode(data["content"])
        self.assertNotIn(b"private-value", encrypted)
        get = Mock(status_code=200)
        get.json.return_value = {"sha": "new-sha", "content": data["content"]}
        with patch.object(app.requests, "get", return_value=get):
            self.assertEqual(store.load(), state)
        self.assertEqual(store.sha, "new-sha")

    def test_invalid_key_cannot_load(self):
        store = app.StateStore()
        get = Mock(status_code=200)
        get.json.return_value = {"sha": "x", "content": base64.b64encode(
            Fernet(Fernet.generate_key()).encrypt(b"{}")).decode()}
        with patch.object(app.requests, "get", return_value=get):
            with self.assertRaisesRegex(RuntimeError, "密文验证失败"):
                store.load()

    def test_saved_state_has_no_expiry(self):
        store = app.StateStore()
        state = {"cookies": [{"name": "session", "value": "saved"}]}
        encrypted = store.cipher.encrypt_at_time(json.dumps(state).encode(), 946684800)
        response = Mock(status_code=200)
        response.json.return_value = {"sha": "old", "content": base64.b64encode(encrypted).decode()}
        with patch.object(app.requests, "get", return_value=response):
            self.assertEqual(store.load(), state)

    def test_cookie_metadata_expiry_is_not_enforced(self):
        session = app.cookie_session([{"name": "session", "value": "saved", "domain": ".nodeseek.com", "path": "/", "expires": 1}])
        try:
            self.assertEqual(session.cookies.get("session"), "saved")
            self.assertNotIn("expires", app.dump_cookies(session)[0])
        finally:
            session.close()

    def test_failed_write_is_fatal(self):
        store = app.StateStore()
        with patch.object(app.requests, "put", return_value=Mock(status_code=403)):
            with self.assertRaisesRegex(RuntimeError, "写回失败"):
                store.save({"cookies": []})

    def test_valid_cookie_never_logs_in(self):
        store = Mock(sha="existing")
        store.load.return_value = {"cookies": [{"value": "saved-cookie"}]}
        with patch.object(app, "StateStore", return_value=store), \
             patch.object(app, "cookie_session", return_value=Mock()), \
             patch.object(app, "attendance", return_value=True), \
             patch.object(app, "login") as login:
            app.main()
        login.assert_not_called()
        store.save.assert_not_called()

    def test_expired_cookie_writes_then_reloads(self):
        events = []
        store = Mock(sha="existing")
        store.load.side_effect = [
            {"cookies": [{"value": "old"}]},
            {"cookies": [{"value": "new"}]},
        ]
        store.save.side_effect = lambda state: events.append("write")
        def session(cookies, headers=None):
            events.append("cookie:" + (cookies[0]["value"] if cookies else "empty"))
            return Mock(headers={})
        def login(_):
            events.append("login")
        with patch.object(app, "StateStore", return_value=store), \
             patch.object(app, "cookie_session", side_effect=session), \
             patch.object(app, "attendance", side_effect=[False, True]), \
             patch.object(app, "login", side_effect=login), \
             patch.object(app, "dump_cookies", return_value=[{"value": "new"}]):
            app.main()
        self.assertEqual(events, ["cookie:old", "cookie:empty", "login", "write", "cookie:new", "write"])
        self.assertEqual(store.load.call_count, 2)

    def test_challenge_does_not_trigger_paid_login(self):
        response = Mock(status_code=403, headers={}, text="")
        with self.assertRaisesRegex(RuntimeError, "HTTP 状态"):
            app.attendance(Mock(post=Mock(return_value=response)))

    def test_captcha_poll_retains_task_id(self):
        created = Mock()
        created.json.return_value = {"errorId": 0, "taskId": "task-1"}
        processing = Mock()
        processing.json.return_value = {"errorId": 0, "status": "processing"}
        ready = Mock()
        ready.json.return_value = {"errorId": 0, "status": "ready", "solution": {"token": "ok"}}
        with patch.dict(os.environ, {"YESCAPTCHA_KEY": "test-key"}), \
             patch.object(app.requests, "post", side_effect=[created, processing, ready]) as request, \
             patch.object(app.time, "sleep"):
            self.assertEqual(app.solve_turnstile(), "ok")
        self.assertEqual(request.call_args_list[2].kwargs["json"]["taskId"], "task-1")

    def test_new_device_verification_is_not_login_success(self):
        response = Mock(status_code=200)
        response.json.return_value = {"success": True, "redirect": "/emailSignIn.html"}
        session = Mock()
        session.post.return_value = response
        with patch.dict(os.environ, {"NS_USERNAME": "test", "NS_PASSWORD": "test"}), \
             patch.object(app, "solve_turnstile", return_value="test-token"):
            with self.assertRaisesRegex(RuntimeError, "人工验证"):
                app.login(session)

    def test_known_device_verification_never_retries_paid_login(self):
        store = Mock(sha="existing")
        store.load.return_value = {"needs_device_verification": True}
        with patch.object(app, "StateStore", return_value=store), \
             patch.object(app, "cookie_session", return_value=Mock()), \
             patch.object(app, "login") as login:
            with self.assertRaisesRegex(RuntimeError, "已跳过付费验证"):
                app.main()
        login.assert_not_called()

    def test_verification_requirement_is_persisted(self):
        store = Mock(sha=None)
        store.load.return_value = {}
        with patch.object(app, "StateStore", return_value=store), \
             patch.object(app, "cookie_session", return_value=Mock()), \
             patch.object(app, "login", side_effect=app.LoginVerificationRequired("verify")):
            with self.assertRaises(app.LoginVerificationRequired):
                app.main()
        self.assertTrue(store.save.call_args.args[0]["needs_device_verification"])

    def test_new_cookie_clears_block_and_is_saved(self):
        store = Mock(sha="existing")
        store.load.return_value = {"needs_device_verification": True}
        with patch.dict(os.environ, {"NS_COOKIE": "session=new-session"}), \
             patch.object(app, "StateStore", return_value=store), \
             patch.object(app, "cookie_session", return_value=Mock()), \
             patch.object(app, "attendance", return_value=True), \
             patch.object(app, "login") as login:
            app.main()
        saved = store.save.call_args.args[0]
        self.assertNotIn("needs_device_verification", saved)
        self.assertEqual(saved["cookies"][0]["value"], "new-session")
        login.assert_not_called()

    def test_already_signed_in_http_400_is_success(self):
        for status in (400, 500):
            with self.subTest(status=status):
                response = Mock(status_code=status)
                response.json.return_value = {"success": False, "message": "今天已完成签到，请勿重复操作"}
                self.assertTrue(app.attendance(Mock(post=Mock(return_value=response))))


class AttendanceOnlyTests(unittest.TestCase):
    def test_only_preflight_and_attendance_even_with_legacy_settings(self):
        today = app.datetime.now(app.ZoneInfo("Asia/Shanghai")).date().isoformat()
        legacy_env = {"NS_COMMENT": "true", "NS_COMMENT_TEXTS": '["test"]', "NS_FEED": "true"}
        for env, progress in (
            ({}, {}),
            (legacy_env, {"comment_progress_date": today, "commented_post_ids": [1, 2]}),
            (legacy_env, {"comment_pending_date": today, "comment_pending_post_id": 3}),
        ):
            with self.subTest(env=env, progress=progress):
                store = Mock(sha="existing")
                store.load.return_value = {"cookies": [{"value": "saved"}], **progress}
                session = Mock()
                session.get.return_value = Mock(status_code=200, text="")
                session.post.return_value = Mock(status_code=200)
                session.post.return_value.json.return_value = {"success": True}
                with patch.dict(os.environ, env, clear=True), \
                     patch.object(app, "StateStore", return_value=store), \
                     patch.object(app, "cookie_session", return_value=session):
                    app.main()

                session.get.assert_called_once_with(app.BASE + "/board", timeout=30)
                session.post.assert_called_once()
                self.assertEqual(session.post.call_args.args[0], app.BASE + "/api/attendance?random=false")
                store.save.assert_not_called()
                session.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()


class AttendanceForbiddenTests(unittest.TestCase):
    def response(self, headers, body="", data=None):
        response = Mock(status_code=403, headers=headers, text=body)
        response.json.return_value = data
        return response

    def test_explicit_expired_session_returns_false(self):
        response = self.response({"Content-Type": "application/json"}, data={"status": 401})
        self.assertFalse(app.attendance(Mock(post=Mock(return_value=response))))

    def test_challenge_overrides_auth_field(self):
        response = self.response({"cf-mitigated": "challenge", "Content-Type": "application/json"},
                                 data={"status": 401})
        with self.assertRaisesRegex(RuntimeError, "Cloudflare"):
            app.attendance(Mock(post=Mock(return_value=response)))

    def test_unknown_denial_never_logs_response_secrets(self):
        for content_type in ("text/html", "application/json", "text/plain"):
            response = self.response({"Content-Type": content_type}, "private-cookie-value",
                                     {"message": "private-cookie-value", "status": 403})
            with self.assertRaises(RuntimeError) as error:
                app.attendance(Mock(post=Mock(return_value=response)))
            self.assertNotIn("private-cookie-value", str(error.exception))

    def test_html_challenge_detected_without_header(self):
        response = self.response({"Content-Type": "text/html"}, "<script src='/cdn-cgi/challenge-platform/test'>")
        with self.assertRaisesRegex(RuntimeError, "Cloudflare"):
            app.attendance(Mock(post=Mock(return_value=response)))

    def test_main_does_not_login_on_challenge(self):
        store = Mock(sha="existing")
        store.load.return_value = {"cookies": [{"value": "saved"}]}
        response = self.response({"cf-mitigated": "challenge"})
        session = Mock(post=Mock(return_value=response))
        with patch.object(app, "StateStore", return_value=store), \
             patch.object(app, "cookie_session", return_value=session), \
             patch.dict(os.environ, {"NS_COOKIE": ""}), \
             patch.object(app.time, "sleep"), \
             patch.object(app, "preflight_session", return_value=None), \
             patch.object(app, "login") as login:
            with self.assertRaisesRegex(RuntimeError, "Cloudflare"):
                app.main()
        login.assert_not_called()
        store.save.assert_not_called()
        session.close.assert_called_once()


class AttendanceRecoveryTests(unittest.TestCase):
    def challenge(self):
        return Mock(status_code=403, headers={"cf-mitigated": "challenge"},
                    text="private-response-value")

    def success(self):
        response = Mock(status_code=200)
        response.json.return_value = {"success": True}
        return response

    def test_main_continues_after_temporary_challenge_without_paid_login(self):
        store = Mock(sha="existing")
        store.load.return_value = {"cookies": [{"value": "saved"}]}
        session = Mock()
        session.post.side_effect = [self.challenge(), self.success()]
        with patch.dict(os.environ, {"NS_COOKIE": "", "NS_COOKIE_WRITE_TOKEN": ""}), \
             patch.object(app, "StateStore", return_value=store), \
             patch.object(app, "cookie_session", return_value=session), \
             patch.object(app.time, "sleep"), \
             patch.object(app, "preflight_session", return_value=None), \
             patch.object(app, "login") as login:
            app.main()
        login.assert_not_called()
        self.assertEqual(session.post.call_count, 2)
        session.close.assert_called_once()

    def test_temporary_challenge_recovers_in_same_session(self):
        session = Mock()
        session.post.side_effect = [self.challenge(), self.success()]
        with patch.object(app.time, "sleep") as sleep:
            self.assertTrue(app.attendance_with_recovery(session))
        self.assertEqual(session.post.call_count, 2)
        sleep.assert_called_once_with(20)

    def test_persistent_challenge_stops_after_three_requests(self):
        session = Mock()
        session.post.return_value = self.challenge()
        with patch.object(app.time, "sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "Cloudflare") as error:
                app.attendance_with_recovery(session)
        self.assertEqual(session.post.call_count, 3)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [20, 40])
        self.assertNotIn("private-response-value", str(error.exception))

    def test_expired_session_is_returned_without_retry(self):
        session = Mock(post=Mock(return_value=Mock(status_code=401)))
        with patch.object(app.time, "sleep") as sleep:
            self.assertFalse(app.attendance_with_recovery(session))
        session.post.assert_called_once()
        sleep.assert_not_called()

    def test_unknown_denial_is_not_retried(self):
        response = Mock(status_code=403, headers={"Content-Type": "application/json"}, text="")
        response.json.return_value = {"status": 403}
        session = Mock(post=Mock(return_value=response))
        with patch.object(app.time, "sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "未确认 Cookie 失效"):
                app.attendance_with_recovery(session)
        session.post.assert_called_once()
        sleep.assert_not_called()

    def test_unconfirmed_network_error_is_not_retried(self):
        session = Mock()
        session.post.side_effect = TimeoutError()
        with patch.object(app.time, "sleep") as sleep:
            with self.assertRaises(TimeoutError):
                app.attendance_with_recovery(session)
        session.post.assert_called_once()
        sleep.assert_not_called()
