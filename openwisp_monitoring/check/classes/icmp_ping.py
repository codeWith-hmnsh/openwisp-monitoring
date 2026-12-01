from icmplib import ICMPLibError, ping

from ..exceptions import OperationalError
from .ping import Ping


class IcmpPing(Ping):
    """Ping check that uses icmplib instead of running fping.

    icmplib sends the ICMP packets from Python, so no process is started
    for each check and the check is cooperative under gevent.

    Unprivileged mode needs the group of the worker to be allowed by the
    ``net.ipv4.ping_group_range`` sysctl.
    """

    def _get_or_create_metric(self, configuration=None):
        # same metric, charts and alerts as the fping based check
        return super()._get_or_create_metric(configuration=configuration or "ping")

    def _ping(self, ip, count, interval, bytes_, timeout):
        try:
            host = ping(
                ip,
                count=count,
                interval=interval / 1000,
                timeout=timeout / 1000,
                payload_size=bytes_,
                privileged=False,
            )
        except ICMPLibError as e:
            raise OperationalError(f"icmplib could not ping {ip}: {e}") from e
        loss = round(host.packet_loss * 100, 2)
        result = {"reachable": int(loss < 100), "loss": loss}
        if result["reachable"]:
            result.update(
                {
                    "rtt_min": host.min_rtt,
                    "rtt_avg": host.avg_rtt,
                    "rtt_max": host.max_rtt,
                }
            )
        return result
