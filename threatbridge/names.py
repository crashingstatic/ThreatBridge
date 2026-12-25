"""Names for addresses (D47): the analyst's hosts file, then the evidence's DHCP and DNS.

Names in evidence can be the attacker's choice, so whoever shows one shows the address, too."""
from .sources import dhcp

MOST = 10          # names given for one address


def shown(name):
    """A name as it may be shown: what doesn't print, or turns the text's direction, is written out."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in name)


class HostNames:
    """`hosts`: {name: [address]} (logons.read_hosts); `leases`: {address: DHCP holdings}; `dns`:
    {name: {address: [first answer, last answer]}}."""

    def __init__(self, hosts, leases, dns):
        self.leases, self.hosts, self.dns = leases, {}, {}
        for name, ips in (hosts or {}).items():
            for ip in ips:
                self.hosts.setdefault(ip, []).append(name)
        for name, seen in dns.items():
            for ip, (first, last) in seen.items():
                self.dns.setdefault(ip, []).append((name, first, last))

    def of(self, ip, when=None):
        """[(name, "hosts file", "DHCP" or "DNS")] of an address at `when` (None: at the end), best first:
        the hosts file's; the machine's that held it then; those DNS answers gave it, the last answer
        before `when` first, then those after it."""
        t = float("inf") if when is None else when
        leases = self.leases.get(ip, [])
        found = [(name, "hosts file") for name in sorted(self.hosts.get(ip, []), key=lambda n: (len(n), n))]
        held = leases[-1] if leases and when is None else dhcp.at(leases, t)
        if held and held[2]:
            found.append((held[2], "DHCP"))
        before = sorted((s for s in self.dns.get(ip, []) if s[1] <= t), key=lambda s: (-min(s[2], t), len(s[0]), s[0]))
        after = sorted((s for s in self.dns.get(ip, []) if s[1] > t), key=lambda s: (s[1], len(s[0]), s[0]))
        out, known = [], set()
        for name, source in found + [(s[0], "DNS") for s in before + after]:
            if name.lower() not in known:
                known.add(name.lower())
                out.append((shown(name), source))
        return out[:MOST]
