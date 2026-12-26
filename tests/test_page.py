"""The page's own texts (D61): names of things. What they mean is in docs/MAP.md."""
import os
import re
from html.parser import HTMLParser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC = os.path.join(ROOT, "threatbridge", "static")


class Texts(HTMLParser):
    """The texts of a page as [(kind, text)], kind "text" or an attribute's name."""

    def __init__(self):
        super().__init__()
        self.found, self.ids = [], set()

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in ("placeholder", "title"):
                self.found.append((name, value))
            elif name == "id":
                self.ids.add(value)

    def handle_data(self, data):
        if data.strip():
            self.found.append(("text", " ".join(data.split())))


def page():
    texts = Texts()
    with open(os.path.join(STATIC, "index.html"), encoding="utf-8") as fh:
        texts.feed(fh.read())
    return texts


def test_the_page_explains_nothing():
    found = page().found
    assert len(found) > 60 and not [text for kind, text in found if kind == "title"]
    # Names have a few words. An example of an expression has more.
    assert not [text for _, text in found if len(text.split()) > 5 and not text.startswith("e.g. ")]
    assert not [text for _, text in found if "=" in text]


def test_the_manual_names_what_the_page_does():
    """Each control and part of the page is in docs/MAP.md, by the name it has on the page."""
    with open(os.path.join(ROOT, "docs", "MAP.md"), encoding="utf-8") as fh:
        manual = re.sub(r"\s+", " ", fh.read())
    with open(os.path.join(STATIC, "index.html"), encoding="utf-8") as fh:
        html = fh.read()
    names = [re.sub(r"<[^>]+>", "", m).strip() for tag in ("h2", "button", "option") for m in re.findall(rf"<{tag}\b[^>]*>(.*?)</{tag}>", html, re.S)]
    names += [re.split(r"<", m)[0].strip() for m in re.findall(r"<label[^>]*>(.*?)</label>", html, re.S)]
    aside = {"ThreatBridge", "Details", "All", "Mark", "Find", "Add", "Save", "Find paths", "All hosts", ""}
    missing = sorted(n for n in set(names) - aside if n not in manual)
    assert not missing
