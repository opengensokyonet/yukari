"""Checks of the lab itself, with plain UDP sockets and the real forwarder.

The forwarder runs in the public namespace. The two hosts meet through it,
learn each other's external address from it, and then send to that address
directly. A gateway counts what reaches it from the other side, so that a
datagram that does not arrive is known to have been sent and to have got that
far.
"""

import contextlib
import os
import re
import secrets
import select
import subprocess
import time
from dataclasses import dataclass
from typing import Callable

from topology import (
    CLIENT,
    ENTITY,
    FULLY_RANDOM,
    MASQUERADE,
    PUBLIC_IP,
    Lab,
    LabError,
)

# For anything that should happen at once on the veth pairs of the lab.
DEADLINE = 3.0
FORWARDER = (PUBLIC_IP, 4433)

# The conntrack timeout of the short-timeout check, and how long a flow is left
# idle to be sure it has expired. The kernel takes whole seconds only, and a
# flow has to survive the set-up of the others and a one-second gap between
# the datagrams of the control, so this cannot be much shorter. The wait is
# real time: conntrack has no other clock.
SHORT_TIMEOUT = 3
IDLE = SHORT_TIMEOUT + 2


class CheckFailed(Exception):
    """What was observed is not what was expected."""


class Inconclusive(Exception):
    """The run cannot tell, by a chance that another run should not repeat."""


def expect(condition, what):
    if not condition:
        raise CheckFailed(what)


def receive(sock, what):
    sock.settimeout(DEADLINE)
    try:
        return sock.recvfrom(2048)
    except TimeoutError:
        raise CheckFailed(f"nothing arrived: {what}") from None


class Lines:
    """The lines a child writes to a pipe, each awaited with a deadline."""

    def __init__(self, pipe):
        self._fd = pipe.fileno()
        self._pending = b""
        self.seen = []

    def next(self, what):
        deadline = time.monotonic() + DEADLINE
        while b"\n" not in self._pending:
            left = max(0, deadline - time.monotonic())
            if not select.select([self._fd], [], [], left)[0]:
                raise CheckFailed(f"the forwarder did not say {what}")
            read = os.read(self._fd, 4096)
            if not read:
                raise CheckFailed(f"the forwarder ended before it said {what}")
            self._pending += read
        line, self._pending = self._pending.split(b"\n", 1)
        self.seen.append(line.decode(errors="replace"))
        return self.seen[-1]

    def expect(self, prefix):
        line = self.next(repr(prefix))
        expect(line.startswith(prefix), f"the forwarder said {line!r}, not {prefix!r}")
        return line[len(prefix) :]


class Forwarder:
    """yukari_udp_forwarder, running in the public namespace of a lab."""

    def __init__(self, lab, program):
        self._token = secrets.token_hex(16)
        child = lab.public.spawn(
            [program, f"{FORWARDER[0]}:{FORWARDER[1]}"],
            env=dict(os.environ, YUKARI_FORWARDER_TOKEN=self._token),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.log = Lines(child.stderr)
        try:
            Lines(child.stdout).expect("listening on ")
        except CheckFailed as failed:
            child.kill()
            said = child.stderr.read().decode(errors="replace").strip()
            raise CheckFailed(f"{failed}; {said}") from None

    def registration(self):
        return f"yukari-forwarder-registration:{self._token}".encode()


def address(text):
    matched = re.fullmatch(r"([0-9.]+):([0-9]+)", text)
    expect(matched, f"not an IPv4 address and port: {text!r}")
    return matched[1], int(matched[2])


def show(where):
    return f"{where[0]}:{where[1]}"


class Pair:
    """A socket on each host that have met through the forwarder.

    The forwarder serves one pair at a time: relaying works for the pair that
    met last.
    """

    def __init__(self, lab, forwarder, port):
        self._lab = lab
        self._sent = 0
        self.sockets = {
            CLIENT: lab.client_host.udp_socket((CLIENT.host_ip, port)),
            ENTITY: lab.entity_host.udp_socket((ENTITY.host_ip, port + 1000)),
        }
        client, entity = self.sockets[CLIENT], self.sockets[ENTITY]

        entity.sendto(forwarder.registration(), FORWARDER)
        entity_at = forwarder.log.expect("registered the entity at ")
        client.sendto(b"hello", FORWARDER)
        client_at = forwarder.log.expect("the client is now ")
        self._arrives(entity, b"hello", FORWARDER, "the first datagram of the client")

        # Each side is told where the other was seen, through the forwarder.
        self.external = {}
        for side, at in ((CLIENT, client_at), (ENTITY, entity_at)):
            peer = ENTITY if side is CLIENT else CLIENT
            self.sockets[side].sendto(at.encode(), FORWARDER)
            told, _ = receive(self.sockets[peer], f"the address of the {side.name}")
            self.external[side] = address(told.decode())
            expect(
                self.external[side][0] == side.external_ip,
                f"the {side.name} was seen at {at}, not at its gateway",
            )

    def _tag(self, what):
        self._sent += 1
        return f"{what} {self._sent}".encode()

    def _arrives(self, sock, payload, source, what):
        got, sender = receive(sock, what)
        expect(got == payload, f"{what}: got {got!r} instead of {payload!r}")
        expect(sender == source, f"{what}: came from {show(sender)}")

    def direct(self, side):
        """Sends one datagram from `side` to the external address of the other
        side. Returns whether it arrived; if not, the gateway of the other side
        has it counted as its own input.
        """
        peer = ENTITY if side is CLIENT else CLIENT
        gateway = (
            self._lab.entity_gateway if peer is ENTITY else self._lab.client_gateway
        )
        before = gateway.peer_counters()
        tag = self._tag(f"direct from the {side.name}")
        self.sockets[side].sendto(tag, self.external[peer])

        deadline = time.monotonic() + DEADLINE
        while True:
            after = gateway.peer_counters()
            change = {name: after[name] - before[name] for name in after}
            if change["peer_local"] or change["peer_forwarded"]:
                break
            expect(
                time.monotonic() < deadline,
                f"a datagram of the {side.name} never reached the other gateway",
            )
            time.sleep(0.01)
        expect(
            change["peer_arrived"] == 1
            and change["peer_local"] + change["peer_forwarded"] == 1,
            f"unexpected counts at the {peer.name} gateway: {change}",
        )
        if change["peer_local"]:
            return False
        # The source is what the other side was told, or the datagram would not
        # have matched the flow of the receiver.
        self._arrives(self.sockets[peer], tag, self.external[side], tag.decode())
        return True

    def relay(self):
        """Sends one datagram each way through the forwarder. It must be the
        next one each socket receives, so nothing else was waiting there."""
        for side, peer in ((CLIENT, ENTITY), (ENTITY, CLIENT)):
            tag = self._tag(f"relayed from the {side.name}")
            self.sockets[side].sendto(tag, FORWARDER)
            self._arrives(self.sockets[peer], tag, FORWARDER, tag.decode())

    def open_direct(self):
        """Both sides send, twice. The first datagram may be lost: it can
        reach a gateway whose host has not sent yet."""
        outcomes = [self.direct(side) for side in (CLIENT, ENTITY, CLIENT, ENTITY)]
        expect(
            all(outcomes[2:]),
            f"the direct path did not open: delivered {outcomes}",
        )
        return outcomes


def delivered(outcomes):
    return f"{sum(outcomes)}/{len(outcomes)}"


def port_report(lab, pair):
    ports = {side: lab.source_ports(side) for side in (CLIENT, ENTITY)}
    return ports, ", ".join(
        f"{side.name} seen by the forwarder at port {pair.external[side][1]}, "
        f"sent to the peer from {ports[side]}"
        for side in (CLIENT, ENTITY)
    )


def direct_opens(lab, forwarder):
    pair = Pair(lab, forwarder, 40000)
    pair.relay()
    outcomes = pair.open_direct()
    ports, report = port_report(lab, pair)
    for side in (CLIENT, ENTITY):
        expect(ports[side] == [pair.external[side][1]], f"ports changed: {report}")
    return f"relay both ways; direct delivered {delivered(outcomes)}, last two both ways; {report}"


def direct_stays_closed(lab, forwarder, nats):
    pair = Pair(lab, forwarder, 40000)
    pair.relay()
    outcomes = [pair.direct(side) for side in (CLIENT, ENTITY, CLIENT, ENTITY)]
    ports, report = port_report(lab, pair)
    for side, nat in zip((CLIENT, ENTITY), nats):
        seen = pair.external[side][1]
        if nat == FULLY_RANDOM and seen in ports[side]:
            raise Inconclusive(f"a random port came out equal to the earlier one: {report}")
        if nat == FULLY_RANDOM:
            expect(len(ports[side]) == 1, f"expected one new port: {report}")
        else:
            expect(ports[side] == [seen], f"expected the same port: {report}")
    expect(not any(outcomes), f"the direct path delivered {delivered(outcomes)}; {report}")
    pair.relay()
    return (
        f"direct delivered {delivered(outcomes)}, all counted at the other gateway; "
        f"{report}; relay still works"
    )


def idle_flows_expire(lab, forwarder):
    for gateway in (lab.client_gateway, lab.entity_gateway):
        gateway.set_udp_timeouts(SHORT_TIMEOUT)

    # Two pairs to leave idle, one to probe each gateway first, and a control
    # that goes on sending.
    idle = {}
    for port, probed in ((40000, CLIENT), (40001, ENTITY)):
        idle[probed] = Pair(lab, forwarder, port)
        idle[probed].open_direct()
    idle_since = time.monotonic()
    control = Pair(lab, forwarder, 40002)
    control.open_direct()

    def control_exchange():
        outcomes = [control.direct(side) for side in (CLIENT, ENTITY)]
        expect(all(outcomes), f"the control lost its direct path: {outcomes}")

    exchanges = 0
    while time.monotonic() - idle_since < IDLE:
        time.sleep(1)
        control_exchange()
        exchanges += 1

    for probed, pair in idle.items():
        other = ENTITY if probed is CLIENT else CLIENT
        expect(
            not pair.direct(other),
            f"the {probed.name} gateway still passed a datagram after the flow was idle",
        )
        # The host behind that gateway sends again, and is reachable again. The
        # next datagram it receives is the new one, so the old one never came.
        expect(pair.direct(probed), f"no way back from the {probed.name} side")
        expect(pair.direct(other), f"the {probed.name} is still unreachable")
    control_exchange()
    return (
        f"after {IDLE} s idle with a {SHORT_TIMEOUT} s timeout, the first datagram to "
        "each side's old address stopped at its gateway and delivery resumed after "
        f"that side sent again; the control delivered in all {exchanges + 1} exchanges"
    )


@dataclass(frozen=True)
class Check:
    name: str
    nats: tuple
    expectation: str
    body: Callable

    def run(self, program, log):
        """Returns the evidence, or raises `CheckFailed` or `Inconclusive`."""
        with Lab(*self.nats, log=log) as lab:
            forwarder = Forwarder(lab, program)
            try:
                return self.body(lab, forwarder)
            finally:
                for line in forwarder.log.seen:
                    log(f"forwarder: {line}")
                # A failure to list them must not hide how the check ended.
                with contextlib.suppress(LabError, subprocess.TimeoutExpired):
                    log(lab.rules().rstrip())


def closed(client_nat, entity_nat):
    def body(lab, forwarder):
        return direct_stays_closed(lab, forwarder, (client_nat, entity_nat))

    return body


CLOSED = "the forwarder passes datagrams; neither direct direction delivers"

# The names give the NAT of the client gateway, then of the entity gateway.
CHECKS = (
    Check(
        "masq-masq",
        (MASQUERADE, MASQUERADE),
        "the forwarder passes datagrams; once both sides have sent, both direct "
        "directions deliver",
        direct_opens,
    ),
    Check(
        "masq-random",
        (MASQUERADE, FULLY_RANDOM),
        CLOSED,
        closed(MASQUERADE, FULLY_RANDOM),
    ),
    Check(
        "random-masq",
        (FULLY_RANDOM, MASQUERADE),
        CLOSED,
        closed(FULLY_RANDOM, MASQUERADE),
    ),
    Check(
        "random-random",
        (FULLY_RANDOM, FULLY_RANDOM),
        CLOSED,
        closed(FULLY_RANDOM, FULLY_RANDOM),
    ),
    Check(
        "short-timeout",
        (MASQUERADE, MASQUERADE),
        "an idle direct path stops delivering to its old address until that side "
        "sends again; a busy one is not affected",
        idle_flows_expire,
    ),
)
