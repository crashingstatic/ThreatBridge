"""Flow record shared by every file data source."""
from dataclasses import dataclass

PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmp"}

# Seconds of silence after which a connection is considered over (Zeek's defaults).
IDLE_TIMEOUT = {"tcp": 300.0, "udp": 60.0, "icmp": 60.0}
DEFAULT_IDLE_TIMEOUT = 60.0

# Ports operating systems give outgoing connections by default: Linux 32768-60999
# (net.ipv4.ip_local_port_range), Windows since Vista 49152-65535 (IANA's dynamic range).
EPHEMERAL_PORTS = range(32768, 65536)

TCP_SYN, TCP_RST, TCP_ACK = 0x02, 0x04, 0x10


# What stopped a connection that never got through: its other end refused it (Zeek's REJ), or a
# firewall or router on the way denied it. They are kept off the map unless a filter asks.
STATES = ("refused", "denied")


class SourceError(Exception):
    """An evidence file can't be read."""


class Stopped(SourceError):
    """The analyst chose not to wait for a long task, or not to go on without some evidence."""


@dataclass(slots=True, frozen=True)
class Flow:
    """One connection, oriented initiator -> responder like a Zeek conn record.

    `packets` and `bytes` cover both directions, `bytes_sent` the initiator's and
    `bytes_received` the responder's (None: the evidence doesn't say); bytes are counted at the
    IP layer.
    """
    src: str
    dst: str
    sport: int
    dport: int
    proto: str        # "tcp", "udp", "icmp", or the IP protocol number
    start: float      # epoch seconds, UTC
    end: float
    packets: int
    bytes: int
    source: str       # evidence file the flow was first seen in
    service: str = "unknown"   # the protocols it carries, as Zeek names them (protocols.py), by commas
    state: str = ""            # one of STATES, or "" for a connection that wasn't stopped
    bytes_sent: int | None = None
    bytes_received: int | None = None

    @property
    def protocols(self):
        return self.service.split(",")


def proto_name(number):
    return PROTO_NAMES.get(number, str(number))


def idle_timeout(proto):
    return IDLE_TIMEOUT.get(proto, DEFAULT_IDLE_TIMEOUT)


# Who started a connection: first the TCP flags (flags_say_reversed); then time (the side seen
# first, when both sides were seen at different times); then the ports (ports_say_reversed).
# When none can tell, the connection is taken both ways (oriented). Whoever sends to a broadcast
# or multicast address starts it: nobody answers from one.

def is_group(address):
    """Whether an address stands for many hosts whatever the network: multicast, or the
    limited broadcast address. `address` as the readers write it: the shortest form, in lower
    case. Compared as text: this runs for every connection of a case."""
    if ":" in address:
        return address.startswith("ff") and address.index(":") == 4       # ff00::/8
    return address == "255.255.255.255" or ("224" <= address[:3] <= "239" and address[3] == ".")


def _to_group(flip, a, b):
    """`flip` (see oriented), corrected for a connection to a broadcast or multicast address.
    The last address of a /24 is taken as its broadcast address only when nothing else tells
    who started the connection: in a larger network it can be a host's."""
    from_a, from_b = is_group(a), is_group(b)
    if from_a == from_b and flip is None:
        from_a, from_b = a.endswith(".255"), b.endswith(".255")
    return flip if from_a == from_b else from_a


def icmp_flags(proto, icmp_type):
    """ICMP echo requests and replies open and answer like a SYN and a SYN-ACK, so they are
    given those flags for telling who started a connection. `proto`: 1 (ICMP) or 58 (ICMPv6)."""
    request, reply = (8, 0) if proto == 1 else (128, 129)
    if icmp_type == request:
        return TCP_SYN
    return TCP_SYN | TCP_ACK if icmp_type == reply else 0


def flags_say_reversed(first, other, packets=False):
    """Whether TCP flags say the `other` side started the connection: True, False, or None
    when they can't tell. `first` and `other` are each side's flags, None for a side never seen:
    with `packets`, those of its first packet; otherwise a NetFlow half's, ORed over the
    connection.

    A SYN without ACK is the client's. A SYN-ACK answered by a RST without ACK is a SYN-ACK scan,
    so it is the client's too. With `packets`, a SYN-ACK answered otherwise is the server's; one
    never answered can't be told from a scan.
    """
    def role(f, answer):
        """What a side's flags `f` say it is, given the other side's `answer`: "client",
        "server", or None (they don't say)."""
        if f is None or not f & TCP_SYN:
            return None
        if not f & TCP_ACK:
            return "client"
        if answer is None:
            return None
        if answer & TCP_RST and not answer & (TCP_SYN | TCP_ACK):
            return "client"                       # a SYN-ACK scan, reset by its target
        return "server" if packets else None
    a, b = role(first, other), role(other, first)
    other_client = b == "client" or a == "server"
    first_client = a == "client" or b == "server"
    return other_client if other_client != first_client else None


def refused(a, b):
    """Whether a TCP connection was refused, from each side's flags ORed together: one side's
    SYN (without ACK) answered only by a RST, never a SYN-ACK. Zeek calls it REJ. Refused
    connections are off the map unless a filter asks: a single port scan would swamp it."""
    def answered_by_reset(x, y):
        return x & TCP_SYN and not x & TCP_ACK and y & TCP_RST and not y & TCP_SYN
    return bool(answered_by_reset(a, b) or answered_by_reset(b, a))


def ports_say_reversed(first, other):
    """Whether the ports say the `other` side started the connection: True, False, or None when
    they can't tell. A well-known port (below 1024) facing one of 1024 or above is the server's;
    failing that, a port in EPHEMERAL_PORTS facing one outside it is the client's."""
    if (first < 1024) != (other < 1024):
        return first < 1024
    if (first in EPHEMERAL_PORTS) != (other in EPHEMERAL_PORTS):
        return first not in EPHEMERAL_PORTS
    return None


def settle(first_flags, other_flags, time_flip, first_port, other_port, packets=False):
    """Who started a connection: the flags, then time, then the ports. True if the `other`
    side did, False if the first side did, None if it can't be told. `time_flip` is what time
    says, in the same way."""
    flip = flags_say_reversed(first_flags, other_flags, packets)
    if flip is None:
        flip = time_flip
    return ports_say_reversed(first_port, other_port) if flip is None else flip


def oriented(flip, a, aport, b, bport, proto, start, end, packets, a_bytes, b_bytes, source, service, state=""):
    """A connection between a:aport and b:bport as flows: one from a (`flip` False) or from b
    (True); when who started it can't be told (None), two flows, one each way. Never one from a
    broadcast or multicast address. `a_bytes` and `b_bytes`: what each side sent (None: unknown)."""
    flows, flip = [], _to_group(flip, a, b)
    nbytes = (a_bytes or 0) + (b_bytes or 0)
    if not flip:
        flows.append(Flow(a, b, aport, bport, proto, start, end, packets, nbytes, source, service, state,
                          a_bytes, b_bytes))
    if flip is not False:
        flows.append(Flow(b, a, bport, aport, proto, start, end, packets, nbytes, source, service, state,
                          b_bytes, a_bytes))
    return flows
