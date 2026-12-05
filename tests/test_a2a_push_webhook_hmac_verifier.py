import contextlib
import io
import json
import unittest
from a2a_push_webhook_hmac_verifier import A2aWebhookVerifier, NonceStore, validate_callback_url
from a2a_push_webhook_hmac_verifier.cli import main


class _FakeClock:
    def __init__(self, now=1700000000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, sec):
        self.now += sec


class TestA2aPushWebhookHmacVerifier(unittest.TestCase):
    def test_sign_and_verify_with_key_rotation(self):
        clk = _FakeClock()
        verifier = A2aWebhookVerifier(keys={"k1": "sec1", "k2": "sec2"}, clock=clk)
        headers, body = verifier.sign_payload({"taskId": "t1", "status": "working"}, key_id="k2")
        res = verifier.verify_request(headers, body)
        self.assertTrue(res.valid)
        self.assertEqual(res.key_id, "k2")

    def test_rejects_tampered_body_and_unknown_key(self):
        clk = _FakeClock()
        verifier = A2aWebhookVerifier(keys={"k1": "sec1"}, clock=clk)
        headers, _ = verifier.sign_payload({"taskId": "t1"}, key_id="k1")
        tampered = verifier.verify_request(headers, b'{"taskId":"t2"}')
        self.assertFalse(tampered.valid)
        self.assertEqual(tampered.reason_code, "INVALID_HMAC")

        headers["X-A2A-Key-Id"] = "k99"
        bad_key = verifier.verify_request(headers, b'{"taskId":"t1"}')
        self.assertEqual(bad_key.reason_code, "UNKNOWN_KEY_ID")

    def test_replay_nonce_and_timestamp_window(self):
        clk = _FakeClock()
        verifier = A2aWebhookVerifier(keys={"k1": "sec1"}, max_skew_seconds=60, clock=clk)
        headers, body = verifier.sign_payload({"taskId": "t1"}, key_id="k1", nonce="n-uniq")
        self.assertTrue(verifier.verify_request(headers, body).valid)
        replay = verifier.verify_request(headers, body)
        self.assertFalse(replay.valid)
        self.assertEqual(replay.reason_code, "REPLAYED_NONCE")

        clk.advance(120)
        expired = verifier.verify_request(headers, body)
        self.assertFalse(expired.valid)
        self.assertEqual(expired.reason_code, "TIMESTAMP_OUT_OF_WINDOW")

    def test_ssrf_blocks_private_loopback_metadata_and_dns_rebinding(self):
        self.assertFalse(validate_callback_url("http://partner.example/hook").allowed)
        self.assertFalse(validate_callback_url("https://169.254.169.254/latest/meta-data").allowed)
        self.assertFalse(validate_callback_url("https://10.0.0.5/hook").allowed)
        self.assertFalse(validate_callback_url("https://[::ffff:127.0.0.1]/hook").allowed)
        self.assertFalse(validate_callback_url("https://user:pass@partner.example/hook").allowed)
        dns_bad = validate_callback_url(
            "https://rebind.partner.example/hook",
            resolve_dns=True,
            dns_resolver=lambda _h: ["192.168.1.10"],
        )
        self.assertFalse(dns_bad.allowed)
        self.assertEqual(dns_bad.reason_code, "SSRF_RESOLVED_PRIVATE_IP")

        ok = validate_callback_url(
            "https://hooks.partner.example/a2a",
            resolve_dns=True,
            dns_resolver=lambda _h: ["93.184.216.34"],
        )
        self.assertTrue(ok.allowed)

    def test_nonce_store_prunes_expired(self):
        store = NonceStore(ttl_seconds=10, max_entries=5)
        self.assertTrue(store.check_and_record("n1", 100.0))
        self.assertFalse(store.check_and_record("n1", 105.0))
        self.assertTrue(store.check_and_record("n1", 111.0))

    def test_cli_demo_and_ssrf_failure(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["signatureVerified"])

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = main(["--callback-url", "https://127.0.0.1/hook"])
        self.assertEqual(rc2, 1)
        self.assertFalse(json.loads(buf2.getvalue())["callbackUrlAllowed"])


if __name__ == "__main__":
    unittest.main()
