"""SIEM sink interface (PoC) — pluggable alerting transports.

Covers: the syslog reference sink emits CEF over a real socket; the registry
builds and filters sinks from config; an absent config yields no sinks (so the
webhook path stays the unchanged default); and one sink failing does not take
the others down."""
import socket
import unittest
from unittest.mock import patch

from app.alerting import service as svc
from app.alerting.sinks import SyslogSink, build_sinks


class TestSyslogSink(unittest.IsolatedAsyncioTestCase):
    async def test_syslog_sink_sends_cef_over_udp(self):
        recv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        recv.bind(("127.0.0.1", 0))
        recv.settimeout(2)
        port = recv.getsockname()[1]
        try:
            sink = SyslogSink(host="127.0.0.1", port=port, protocol="udp")
            await sink.deliver(
                "dlp_block_secrets", {"user": "alice", "matched": "api_key"}
            )
            data, _ = recv.recvfrom(65535)
        finally:
            recv.close()

        msg = data.decode("utf-8")
        self.assertTrue(msg.startswith("<"))           # RFC 5424 PRI
        self.assertIn(">1 ", msg)                       # syslog version 1
        self.assertIn("ai-governance-gateway", msg)     # APP-NAME
        self.assertIn("dlp_block_secrets", msg)         # event type (MSGID)
        self.assertIn("CEF:", msg)                      # CEF payload rides the MSG


class TestSinkRegistry(unittest.TestCase):
    def test_build_sinks_parses_enabled_and_skips_disabled_and_unknown(self):
        config = {
            "siem_sinks": [
                {"type": "syslog", "enabled": True, "host": "siem.example",
                 "port": 1514, "protocol": "tcp"},
                {"type": "syslog", "enabled": False, "host": "off.example"},
                {"type": "splunk_hec", "enabled": True,
                 "url": "https://splunk:8088/x", "token": "t"},
                {"type": "nope", "enabled": True},
            ]
        }
        sinks = build_sinks(config)
        self.assertEqual([s.name for s in sinks], ["syslog", "splunk_hec"])
        self.assertEqual(sinks[0].port, 1514)
        self.assertEqual(sinks[0].protocol, "tcp")

    def test_build_sinks_skips_misconfigured_without_raising(self):
        # syslog spec without a host -> KeyError inside build -> skipped.
        sinks = build_sinks({"siem_sinks": [{"type": "syslog", "enabled": True}]})
        self.assertEqual(sinks, [])

    def test_build_sinks_empty_when_absent(self):
        self.assertEqual(build_sinks({}), [])
        self.assertEqual(build_sinks({"siem_sinks": []}), [])


class TestDispatchIsolation(unittest.IsolatedAsyncioTestCase):
    async def test_one_sink_failure_does_not_stop_others(self):
        delivered = []

        class _Boom:
            name = "boom"

            async def deliver(self, event_type, payload):
                raise RuntimeError("collector down")

        class _Ok:
            name = "ok"

            async def deliver(self, event_type, payload):
                delivered.append(event_type)

        with patch("app.alerting.sinks.build_sinks", return_value=[_Boom(), _Ok()]):
            dispatched = await svc._dispatch_to_sinks("auth_failure", {}, {})

        self.assertTrue(dispatched)
        self.assertEqual(delivered, ["auth_failure"])  # _Ok ran despite _Boom

    async def test_no_sinks_reports_not_dispatched(self):
        with patch("app.alerting.sinks.build_sinks", return_value=[]):
            dispatched = await svc._dispatch_to_sinks("auth_failure", {}, {})
        self.assertFalse(dispatched)


class TestSentinelSink(unittest.TestCase):
    def test_signature_matches_data_collector_api_spec(self):
        import base64
        import hashlib
        import hmac

        from app.alerting.sinks import SentinelSink

        key = base64.b64encode(b"super-secret-shared-key").decode()
        sink = SentinelSink(workspace_id="ws-123", shared_key=key)
        rfc = "Mon, 01 Jan 2026 00:00:00 GMT"
        got = sink._signature(42, rfc)

        # Recompute the SharedKey signature independently from the spec.
        canonical = f"POST\n42\napplication/json\nx-ms-date:{rfc}\n/api/logs"
        digest = hmac.new(
            base64.b64decode(key), canonical.encode("utf-8"), hashlib.sha256
        ).digest()
        expected = f"SharedKey ws-123:{base64.b64encode(digest).decode()}"
        self.assertEqual(got, expected)

    def test_build_sinks_adds_sentinel(self):
        from app.alerting.sinks import SentinelSink, build_sinks

        sinks = build_sinks({"siem_sinks": [
            {"type": "sentinel", "enabled": True, "workspace_id": "w",
             "shared_key": "a2V5", "log_type": "MyTable"},
        ]})
        self.assertEqual([s.name for s in sinks], ["sentinel"])
        self.assertIsInstance(sinks[0], SentinelSink)
        self.assertEqual(sinks[0].log_type, "MyTable")
