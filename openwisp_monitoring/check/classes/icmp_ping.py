from time import time

from icmplib import (
    PID,
    ICMPError,
    ICMPLibError,
    ICMPRequest,
    ICMPSocketError,
    ICMPv4Socket,
    ICMPv6Socket,
    TimeoutExceeded,
    is_ipv6_address,
)

from ..exceptions import OperationalError
from .ping import Ping


def ping_like_fping(ip, count, interval, timeout, payload_size):
    """Pings ``ip`` like ``fping -c count -p interval -t timeout`` and returns the RTTs in ms.

    ``interval`` and ``timeout`` are in seconds. Packets are sent every ``interval``
    without waiting for the replies, and each packet may get a reply within
    ``timeout``. So an offline host costs about
    ``(count - 1) * interval + timeout``, like fping, instead of
    ``count * timeout`` with ``icmplib.ping()``.
    """
    socket_class = ICMPv6Socket if is_ipv6_address(ip) else ICMPv4Socket
    pending = {}  # sequence -> request
    rtts = []
    with socket_class(privileged=False) as sock:
        sent = 0
        next_send = time()
        deadline = None
        while True:
            now = time()
            if sent < count and now >= next_send:
                request = ICMPRequest(
                    destination=ip, id=PID, sequence=sent, payload_size=payload_size
                )
                try:
                    sock.send(request)
                    pending[sent] = request
                except ICMPSocketError:
                    pass  # for example "network unreachable": the packet is lost
                sent += 1
                next_send += interval
                if sent == count:
                    deadline = time() + timeout
                continue
            if sent == count and (not pending or now >= deadline):
                break
            wait_until = next_send if sent < count else deadline
            try:
                reply = sock.receive(timeout=max(wait_until - now, 0.001))
            except TimeoutExceeded:
                continue
            request = pending.get(reply.sequence)
            if request is None or reply.source != ip:
                continue
            try:
                reply.raise_for_status()
            except ICMPError:
                continue  # destination unreachable and similar: the packet is lost
            rtt = reply.time - request.time
            if rtt <= timeout:
                del pending[reply.sequence]
                rtts.append(rtt * 1000)
    return rtts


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
            rtts = ping_like_fping(
                ip,
                count=count,
                interval=interval / 1000,
                timeout=timeout / 1000,
                payload_size=bytes_,
            )
        except ICMPLibError as e:
            raise OperationalError(f"icmplib could not ping {ip}: {e}") from e
        loss = round((count - len(rtts)) / count * 100, 2)
        result = {"reachable": int(loss < 100), "loss": loss}
        if result["reachable"]:
            result.update(
                {
                    "rtt_min": round(min(rtts), 3),
                    "rtt_avg": round(sum(rtts) / len(rtts), 3),
                    "rtt_max": round(max(rtts), 3),
                }
            )
        return result
