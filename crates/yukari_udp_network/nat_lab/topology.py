"""Network namespaces with two NAT gateways, for tests on real UDP.

    client host -- client gateway -- public -- entity gateway -- entity host

Nothing here may run in a network namespace that something else uses: call
`not_isolated` first and do nothing if it returns a reason. No namespace gets a
name under /run/netns; each lasts as long as a process that holds it.
"""

import ctypes
import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
from dataclasses import dataclass

COMMANDS = ("unshare", "nsenter", "ip", "nft")

# The kinds of NAT a gateway can do, as the nft statement that does it.
MASQUERADE = "masquerade"
FULLY_RANDOM = "masquerade fully-random"

PUBLIC_IP = "198.51.100.10"

TABLE = "natlab"
COMMAND_DEADLINE = 10
# Devices some kernels put into every new network namespace.
FALLBACK_TUNNELS = frozenset(
    "erspan0 gre0 gretap0 ip6gre0 ip6tnl0 ip_vti0 ip6_vti0 sit0 tunl0".split()
)
UDP_TIMEOUT_KEYS = (
    "netfilter/nf_conntrack_udp_timeout",
    "netfilter/nf_conntrack_udp_timeout_stream",
)

# Holds a network namespace until its standard input closes, which also happens
# if the lab dies.
HOLDER = "import os, sys; os.write(1, b'r'); sys.stdin.buffer.read()"

# Makes a UDP socket in the namespace it runs in and hands it back. A socket
# stays in the namespace it was made in, whoever uses it.
MAKE_SOCKET = """
import socket, sys
channel = socket.socket(fileno=int(sys.argv[1]))
made = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
made.bind((sys.argv[2], int(sys.argv[3])))
socket.send_fds(channel, [b"s"], [made.fileno()])
"""

WRITE_SYSCTL = """
import pathlib, sys
path = pathlib.Path("/proc/sys/net") / sys.argv[1]
path.write_text(sys.argv[2])
print(path.read_text().strip())
"""

_libc = ctypes.CDLL(None, use_errno=True)


def _die_with_parent():
    # PR_SET_PDEATHSIG: nothing the lab starts outlives it, even if it is killed.
    _libc.prctl(1, signal.SIGKILL)


class LabError(Exception):
    """A command of the lab failed."""


def _no_log(_line):
    pass


def _command(argv, log, stdin=None, shown=None, pass_fds=()):
    shown = shown or shlex.join(argv)
    log(f"+ {shown}")
    if stdin:
        log("".join(f"  | {line}\n" for line in stdin.splitlines()).rstrip())
    result = subprocess.run(
        argv,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=COMMAND_DEADLINE,
        pass_fds=pass_fds,
        preexec_fn=_die_with_parent,
    )
    if result.returncode != 0:
        raise LabError(f"{shown}: exit {result.returncode}: {result.stderr.strip()}")
    return result.stdout


def missing_commands():
    """The external commands the lab needs and cannot find."""
    return [name for name in COMMANDS if shutil.which(name) is None]


def not_isolated(log=_no_log):
    """Why the current network namespace may be in use, or None.

    Only reads. A namespace that was just made has no interface but the
    loopback one and no route.
    """
    others = sorted(
        name
        for _, name in socket.if_nameindex()
        if name != "lo" and name not in FALLBACK_TUNNELS
    )
    if others:
        return f"this network namespace has interfaces of its own ({', '.join(others)})"
    if _command(["ip", "-4", "route", "show", "table", "main"], log).strip():
        return "this network namespace has routes of its own"
    return None


def unsupported(log=_no_log):
    """Why the lab cannot be built here, or None.

    Writes to the current network namespace: call `not_isolated` first.
    """
    try:
        _command("ip link add natlab0 type veth peer name natlab1".split(), log)
        _command("ip link del natlab0".split(), log)
    except LabError as error:
        return f"cannot create a veth pair in this namespace ({error})"
    probe = None
    try:
        probe = Namespace("probe", log)
        probe.nft(f"""
table ip {TABLE} {{
    set ports {{ type inet_service; flags dynamic; }}
    chain translate {{
        type nat hook postrouting priority srcnat;
        meta l4proto udp {FULLY_RANDOM}
    }}
}}
""")
        for key in UDP_TIMEOUT_KEYS:
            probe.sysctl(key, 30)
    except LabError as error:
        return f"no network namespaces or no nftables NAT with conntrack here ({error})"
    finally:
        if probe:
            probe.close()
    return None


class Namespace:
    """A network namespace of its own, and what was started in it."""

    def __init__(self, role, log=_no_log):
        self.role = role
        self._log = log
        self._children = []
        self._sockets = []
        self._holder = subprocess.Popen(
            ["unshare", "--net", "--", sys.executable, "-I", "-c", HOLDER],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            preexec_fn=_die_with_parent,
        )
        self.pid = self._holder.pid
        self._path = f"/proc/{self.pid}/ns/net"
        if self._holder.stdout.read(1) != b"r":
            reason = self._holder.stderr.read().decode(errors="replace").strip()
            self.close()
            raise LabError(f"cannot make a network namespace: {reason}")
        if os.readlink(self._path) == os.readlink("/proc/self/ns/net"):
            self.close()
            raise LabError("unshare did not make a new network namespace")
        log(f"namespace of the {role}: held by process {self.pid}")

    def _enter(self, argv):
        return ["nsenter", f"--net={self._path}", "--", *argv]

    def run(self, argv, stdin=None, shown=None):
        """Runs a command in the namespace to its end and returns its output."""
        shown = f"[{self.role}] {shown or shlex.join(argv)}"
        return _command(self._enter(argv), self._log, stdin, shown)

    def spawn(self, argv, **options):
        """Starts a program in the namespace; closing the namespace kills it.

        The options are those of `subprocess.Popen`.
        """
        self._log(f"+ [{self.role}] {shlex.join(argv)} &")
        child = subprocess.Popen(
            self._enter(argv), preexec_fn=_die_with_parent, **options
        )
        self._children.append(child)
        return child

    def udp_socket(self, address):
        """A UDP socket of this namespace, bound to `address`."""
        ours, theirs = socket.socketpair()
        with ours, theirs:
            _command(
                self._enter(
                    [sys.executable, "-I", "-c", MAKE_SOCKET, str(theirs.fileno())]
                    + [address[0], str(address[1])]
                ),
                self._log,
                shown=f"[{self.role}] bind a UDP socket to {address[0]}:{address[1]}",
                pass_fds=(theirs.fileno(),),
            )
            _, descriptors, _, _ = socket.recv_fds(ours, 1, 1)
        made = socket.socket(fileno=descriptors[0])
        self._sockets.append(made)
        return made

    def nft(self, ruleset):
        self.run(["nft", "-f", "-"], stdin=ruleset)

    def sysctl(self, key, value):
        """Sets /proc/sys/net/`key` in the namespace and reads it back."""
        written = self.run(
            [sys.executable, "-I", "-c", WRITE_SYSCTL, key, str(value)],
            shown=f"set net/{key} to {value}",
        ).strip()
        if written != str(value):
            raise LabError(f"net/{key} of the {self.role} reads {written}, not {value}")

    def close(self):
        for made in self._sockets:
            made.close()
        for child in self._children:
            child.kill()
            child.wait()
            for stream in (child.stdin, child.stdout, child.stderr):
                if stream:
                    stream.close()
        self._sockets, self._children = [], []
        self._holder.stdin.close()
        try:
            self._holder.wait(timeout=COMMAND_DEADLINE)
        except subprocess.TimeoutExpired:
            self._holder.kill()
            self._holder.wait()
        self._holder.stdout.close()
        self._holder.stderr.close()


@dataclass(frozen=True)
class Side:
    """The addresses of one host and its gateway."""

    name: str
    host_ip: str
    lan_gateway_ip: str
    lan: str
    external_ip: str
    public_link_ip: str


CLIENT = Side(
    "client", "10.77.1.2", "10.77.1.1", "10.77.1.0/24", "192.0.2.1", "192.0.2.2"
)
ENTITY = Side(
    "entity", "10.77.2.2", "10.77.2.1", "10.77.2.0/24", "203.0.113.1", "203.0.113.2"
)


class Gateway(Namespace):
    """The namespace of the gateway between one host and the public network."""

    def __init__(self, side, peer, log=_no_log):
        super().__init__(f"{side.name} gateway", log)
        self.side = side
        self.peer = peer

    def set_nat(self, nat):
        """Replaces the rules of the gateway. Flows it already tracks keep
        their translation, so set this before the flows it is meant for.

        The counters count the UDP datagrams that come from the external
        address of the other side: all that arrive, those that are for the
        gateway itself and those that are passed on to the host.
        """
        # A gateway has no listener on its external address, but it would still
        # track a datagram that arrives there for it. That entry takes the
        # address and port pair, so that the host behind, if it sends to the
        # same peer afterwards, gets another source port and the peer can no
        # longer be reached. Home routers drop such datagrams; so does this.
        # What is translated back for the host is forwarded, not input.
        peer = f'iifname "wan" ip saddr {self.peer.external_ip} meta l4proto udp'
        self.nft(f"""
add table ip {TABLE}
delete table ip {TABLE}
table ip {TABLE} {{
    counter peer_arrived {{ }}
    counter peer_local {{ }}
    counter peer_forwarded {{ }}
    chain arrived {{
        type filter hook prerouting priority mangle; policy accept;
        {peer} counter name "peer_arrived"
    }}
    chain local {{
        type filter hook input priority filter; policy accept;
        {peer} counter name "peer_local"
        iifname "wan" meta l4proto udp drop
    }}
    chain passed {{
        type filter hook forward priority filter; policy accept;
        oifname "lan" {peer} counter name "peer_forwarded"
    }}
    chain translate {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wan" ip saddr {self.side.lan} meta l4proto udp {nat}
    }}
}}
""")

    def peer_counters(self):
        """The packet counts of the three counters of `set_nat`."""
        listed = json.loads(
            self.run(["nft", "-j", "list", "counters", "table", "ip", TABLE])
        )
        return {
            item["counter"]["name"]: item["counter"]["packets"]
            for item in listed["nftables"]
            if "counter" in item
        }

    def set_udp_timeouts(self, seconds):
        """How long conntrack keeps an idle UDP flow. Set it before the flows
        it is meant for."""
        for key in UDP_TIMEOUT_KEYS:
            self.sysctl(key, seconds)


class Lab:
    """The five namespaces, made on entry and gone on exit.

    The hosts are `client_host` and `entity_host`, at `CLIENT.host_ip` and
    `ENTITY.host_ip`; `public` has `PUBLIC_IP`; the gateways translate to
    `CLIENT.external_ip` and `ENTITY.external_ip`.
    """

    def __init__(
        self,
        client_nat=MASQUERADE,
        entity_nat=MASQUERADE,
        *,
        log=_no_log,
    ):
        self._nats = (client_nat, entity_nat)
        self._log = log
        self._namespaces = []

    def __enter__(self):
        try:
            self._build()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        for namespace in reversed(self._namespaces):
            namespace.close()
        self._namespaces = []

    def _add(self, namespace):
        self._namespaces.append(namespace)
        return namespace

    def _build(self):
        log = self._log
        self.client_host = self._add(Namespace("client host", log))
        self.client_gateway = self._add(Gateway(CLIENT, ENTITY, log))
        self.public = self._add(Namespace("public", log))
        self.entity_gateway = self._add(Gateway(ENTITY, CLIENT, log))
        self.entity_host = self._add(Namespace("entity host", log))
        sides = (
            (CLIENT, self.client_host, self.client_gateway),
            (ENTITY, self.entity_host, self.entity_gateway),
        )

        # Both ends of each pair are made where they belong, so the namespace
        # the lab runs in never has them.
        for side, host, gateway in sides:
            for near, near_name, far, far_name in (
                (gateway, "lan", host, "eth0"),
                (gateway, "wan", self.public, side.name),
            ):
                _command(
                    ["ip", "link", "add", near_name, "netns", str(near.pid)]
                    + ["type", "veth", "peer", "name", far_name]
                    + ["netns", str(far.pid)],
                    log,
                )

        public = [f"addr add {PUBLIC_IP}/32 dev lo", "link set lo up"]
        for side, host, gateway in sides:
            host.run(
                ["ip", "-batch", "-"],
                stdin=f"link set lo up\n"
                f"addr add {side.host_ip}/24 dev eth0\n"
                f"link set eth0 up\n"
                f"route add default via {side.lan_gateway_ip}\n",
            )
            gateway.run(
                ["ip", "-batch", "-"],
                stdin=f"link set lo up\n"
                f"addr add {side.lan_gateway_ip}/24 dev lan\n"
                f"addr add {side.external_ip}/30 dev wan\n"
                f"link set lan up\n"
                f"link set wan up\n",
            )
            public += [
                f"addr add {side.public_link_ip}/30 dev {side.name}",
                f"link set {side.name} up",
            ]
        self.public.run(["ip", "-batch", "-"], stdin="\n".join(public) + "\n")
        for side, _, gateway in sides:
            gateway.run(
                ["ip", "route", "add", "default", "via", side.public_link_ip]
            )
        for router in (self.client_gateway, self.public, self.entity_gateway):
            router.sysctl("ipv4/ip_forward", 1)

        # The public network records the source ports of what one gateway sends
        # to the other.
        rules = []
        for side, peer in ((CLIENT, ENTITY), (ENTITY, CLIENT)):
            rules.append(
                f"ip saddr {side.external_ip} ip daddr {peer.external_ip} "
                f"ip protocol udp add @{side.name}_ports {{ udp sport }}"
            )
        self.public.nft(f"""
table ip {TABLE} {{
    set client_ports {{ type inet_service; flags dynamic; size 64; }}
    set entity_ports {{ type inet_service; flags dynamic; size 64; }}
    chain passed {{
        type filter hook forward priority filter; policy accept;
        {rules[0]}
        {rules[1]}
    }}
}}
""")
        for (_, _, gateway), nat in zip(sides, self._nats):
            gateway.set_nat(nat)

    def source_ports(self, side):
        """The source ports, as the public network saw them, of the datagrams
        that the gateway of `side` sent to the other gateway."""
        listed = json.loads(
            self.public.run(
                ["nft", "-j", "list", "set", "ip", TABLE, f"{side.name}_ports"]
            )
        )
        (found,) = [item["set"] for item in listed["nftables"] if "set" in item]
        return sorted(found.get("elem", []))

    def rules(self):
        """The rules and counts of the gateways and the public network."""
        routers = (self.client_gateway, self.public, self.entity_gateway)
        return "".join(
            f"--- {router.role}\n{router.run(['nft', 'list', 'ruleset'])}"
            for router in routers
        )
