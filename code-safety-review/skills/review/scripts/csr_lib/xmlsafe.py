"""Parse untrusted XML (MSBuild, NuGet, Maven) without DTD/entity expansion. Standard library only."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Optional, Tuple

_DTD = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.I)
_DECL = re.compile(r"^\s*<\?xml[^>]*\?>", re.I)


def parse(text: str) -> Tuple[Optional[ET.Element], Optional[str]]:
    """Return (root, None) or (None, "dtd" | "syntax"). Namespaces are stripped from tags."""
    if text is None:
        return None, "syntax"
    text = text.lstrip("\ufeff")
    if _DTD.search(text):
        return None, "dtd"
    # The text is already decoded; an encoding declaration (e.g. utf-16) would confuse the parser.
    text = _DECL.sub("", text, count=1)
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError, RecursionError):
        return None, "syntax"
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    return root, None


def line_of_attr(text: str, needle: str) -> Optional[int]:
    i = (text or "").find(needle)
    return None if i < 0 else text.count("\n", 0, i) + 1
