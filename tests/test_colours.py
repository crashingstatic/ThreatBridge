"""The map's colours (D47): each stands out from what it is drawn on (WCAG contrast), and two with different
meanings can be told apart, by colour-blind analysts too (CIEDE2000 under simulated protanopia, deuteranopia
and tritanopia, as Machado and others, 2009). The page's style sheet has the same ones."""
import itertools
import math
import re
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parent.parent / "threatbridge" / "static"
COLORS = dict(re.findall(r'(\w+): "(#[0-9a-f]{6})"', re.search(r"const COLORS = \{(.*?)\};", (STATIC / "js" / "canvas.js").read_text(), re.S)[1]))
CSS = dict(re.findall(r"--([\w-]+): (#[0-9a-f]{6});", (STATIC / "style.css").read_text()))
LINES = ("edge", "compromised", "attack", "route", "up", "down", "selected", "protocol")
HOSTS = ("node", "root", "outside", "compromised")
BORDERS = ("up", "down", "mark")                  # around a host, whatever it is
SEEN = {   # linear RGB as it is seen
    "normal": ((1, 0, 0), (0, 1, 0), (0, 0, 1)),
    "protanopia": ((.152286, 1.052583, -.204868), (.114503, .786281, .099216), (-.003882, -.048116, 1.051998)),
    "deuteranopia": ((.367322, .860646, -.227968), (.280085, .672501, .047413), (-.011820, .042940, .968881)),
    "tritanopia": ((1.255528, -.076749, -.178779), (-.078411, .930809, .147602), (.004733, .691367, .303900))}


def linear(colour):
    parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    return [c / 12.92 if c <= .04045 else ((c + .055) / 1.055) ** 2.4 for c in parts]


def times(matrix, v):
    return [sum(a * b for a, b in zip(row, v)) for row in matrix]


def contrast(a, b):
    a, b = sorted((times(((.2126, .7152, .0722),), linear(c))[0] for c in (a, b)), reverse=True)
    return (a + .05) / (b + .05)


def lab(colour, sight):
    seen = [min(1, max(0, c)) for c in times(SEEN[sight], linear(colour))]
    xyz = times(((.4124, .3576, .1805), (.2126, .7152, .0722), (.0193, .1192, .9505)), seen)
    x, y, z = (t ** (1 / 3) if t > .008856 else 7.787 * t + 16 / 116 for t in (xyz[0] / .95047, xyz[1], xyz[2] / 1.08883))
    return 116 * y - 16, 500 * (x - y), 200 * (y - z)


def difference(p, q):
    """CIEDE2000 between two CIELAB colours."""
    (l1, a1, b1), (l2, a2, b2) = p, q
    mean = (math.hypot(a1, b1) + math.hypot(a2, b2)) / 2
    g = 1 + .5 * (1 - math.sqrt(mean ** 7 / (mean ** 7 + 25 ** 7)))
    c1, c2 = math.hypot(a1 * g, b1), math.hypot(a2 * g, b2)
    h1, h2 = (math.degrees(math.atan2(b, a * g)) % 360 for a, b in ((a1, b1), (a2, b2)))
    turn = 0 if not c1 * c2 else (h2 - h1 + 180) % 360 - 180
    hue = (h1 + h2) / 2 if abs(h1 - h2) <= 180 else ((h1 + h2 + 360) / 2) % 360
    cos = lambda degrees: math.cos(math.radians(degrees))  # noqa: E731
    t = 1 - .17 * cos(hue - 30) + .24 * cos(2 * hue) + .32 * cos(3 * hue + 6) - .2 * cos(4 * hue - 63)
    light, chroma = (l1 + l2) / 2 - 50, (c1 + c2) / 2
    dl = (l2 - l1) / (1 + .015 * light ** 2 / math.sqrt(20 + light ** 2))
    dc = (c2 - c1) / (1 + .045 * chroma)
    dh = 2 * math.sqrt(c1 * c2) * math.sin(math.radians(turn / 2)) / (1 + .015 * chroma * t)
    twist = -2 * math.sqrt(chroma ** 7 / (chroma ** 7 + 25 ** 7)) * math.sin(math.radians(60 * math.exp(-((hue - 275) / 25) ** 2)))
    return math.sqrt(dl ** 2 + dc ** 2 + dh ** 2 + twist * dc * dh)


def test_the_measures_against_published_values():
    # Sharma, Wu and Dalal, 2005: pairs 1, 7, 17 and 34 of their test data.
    for p, q, want in (((50, 2.6772, -79.7751), (50, 0, -82.7485), 2.0425), ((50, 0, 0), (50, -1, 2), 2.3669),
                       ((50, 2.5, 0), (73, 25, -18), 27.1492), ((2.0776, .0795, -1.1350), (.9033, -.0636, -.5514), .9082)):
        assert difference(p, q) == pytest.approx(want, abs=1e-4) == difference(q, p)
    assert contrast("#ffffff", "#000000") == pytest.approx(21) and contrast("#777777", "#ffffff") == pytest.approx(4.48, abs=.01)


def test_the_page_and_the_map_have_the_same_colours():
    assert {k: CSS[k] for k in COLORS if k != "protocol"} == {k: v for k, v in COLORS.items() if k != "protocol"}
    assert set(LINES) | set(HOSTS) | set(BORDERS) | {"outline"} == set(COLORS)


@pytest.mark.parametrize("name", sorted(COLORS))
def test_every_colour_stands_out(name):
    for ground in ("bg", "panel"):             # the map; the legend and the list of connections
        assert contrast(COLORS[name], CSS[ground]) >= 3, ground


@pytest.mark.parametrize("sight", SEEN)
def test_colours_with_different_meanings_are_told_apart(sight):
    pairs = [*itertools.combinations(LINES, 2), *itertools.combinations(HOSTS, 2), *itertools.product(HOSTS, BORDERS),
             *itertools.combinations(BORDERS, 2)]
    alike = {(a, b): round(d, 1) for a, b in pairs if (d := difference(lab(COLORS[a], sight), lab(COLORS[b], sight))) < 10}
    assert not alike


def test_text_can_be_read():
    for text in ("text", "muted", "error", "warn", "link"):
        assert contrast(CSS[text], CSS["panel"]) >= 4.5, text
