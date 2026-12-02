import time
from unittest.mock import patch

from django.test import TestCase
from icmplib import SocketPermissionError
from swapper import load_model

from ...device.tests import TestDeviceMonitoringMixin
from ..classes import Ping
from ..classes.icmp_ping import ping_like_fping
from ..exceptions import OperationalError
from . import _FPING_REACHABLE, _FPING_UNREACHABLE

Check = load_model("check", "Check")
_PING_LIKE_FPING = "openwisp_monitoring.check.classes.icmp_ping.ping_like_fping"


class TestIcmpPing(TestDeviceMonitoringMixin, TestCase):
    _ICMP_PING = "openwisp_monitoring.check.classes.IcmpPing"
    _PING = "openwisp_monitoring.check.classes.Ping"

    def setUp(self):
        super().setUp()
        self.device = self._create_device(organization=self._create_org())
        self.device.management_ip = "127.0.0.1"

    def _check(self, check_type):
        return Check(
            name="Ping check",
            check_type=check_type,
            content_object=self.device,
            params={},
        )

    @patch(_PING_LIKE_FPING)
    def test_same_result_format_as_fping(self, mocked_ping):
        with self.subTest("reachable"):
            mocked_ping.return_value = [0.04, 0.05, 0.06, 0.05, 0.05]
            with patch.object(Ping, "_command", return_value=_FPING_REACHABLE):
                fping_result = self._check(self._PING).perform_check(store=False)
            icmp_result = self._check(self._ICMP_PING).perform_check(store=False)
            self.assertEqual(set(icmp_result), set(fping_result))
            self.assertEqual(icmp_result["reachable"], 1)
            self.assertEqual(icmp_result["loss"], 0.0)
            self.assertEqual(icmp_result["rtt_min"], 0.04)
            self.assertEqual(icmp_result["rtt_avg"], 0.05)
            self.assertEqual(icmp_result["rtt_max"], 0.06)

        with self.subTest("partial loss"):
            mocked_ping.return_value = [0.04, 0.06]
            icmp_result = self._check(self._ICMP_PING).perform_check(store=False)
            self.assertEqual(icmp_result["reachable"], 1)
            self.assertEqual(icmp_result["loss"], 60.0)

        with self.subTest("unreachable"):
            mocked_ping.return_value = []
            with patch.object(Ping, "_command", return_value=_FPING_UNREACHABLE):
                fping_result = self._check(self._PING).perform_check(store=False)
            icmp_result = self._check(self._ICMP_PING).perform_check(store=False)
            self.assertEqual(icmp_result, fping_result)

    @patch(_PING_LIKE_FPING, return_value=[0.1, 0.1, 0.1])
    def test_params_are_converted(self, mocked_ping):
        check = self._check(self._ICMP_PING)
        check.params = {"count": 3, "interval": 100, "bytes": 64, "timeout": 500}
        check.perform_check(store=False)
        mocked_ping.assert_called_once_with(
            "127.0.0.1", count=3, interval=0.1, timeout=0.5, payload_size=64
        )

    @patch(
        "openwisp_monitoring.check.classes.icmp_ping.ICMPv4Socket",
        side_effect=SocketPermissionError(False),
    )
    def test_permission_error(self, mocked_socket):
        with self.assertRaises(OperationalError) as ctx:
            self._check(self._ICMP_PING).perform_check(store=False)
        self.assertIn("icmplib could not ping 127.0.0.1", str(ctx.exception))

    def test_real_ping_localhost(self):
        result = self._check(self._ICMP_PING).perform_check(store=False)
        self.assertEqual(result["reachable"], 1)
        self.assertEqual(result["loss"], 0.0)

    def test_offline_host_waits_like_fping(self):
        # 10.255.255.1 should not answer: fping would need about
        # (count - 1) * interval + timeout = 2 * 0.05 + 0.3 = 0.4 s
        start = time.monotonic()
        rtts = ping_like_fping(
            "10.255.255.1", count=3, interval=0.05, timeout=0.3, payload_size=56
        )
        elapsed = time.monotonic() - start
        self.assertEqual(rtts, [])
        self.assertLess(elapsed, 0.7)
