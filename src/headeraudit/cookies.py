"""Parse Set-Cookie headers without ever keeping the cookie value."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict

_SESSION_NAME = re.compile(r"sess|sid\b|auth|token|jwt|login|remember", re.IGNORECASE)


@dataclass
class Cookie:
    name: str
    attrs: Dict[str, str] = field(default_factory=dict)  # lower-cased attribute names

    @property
    def secure(self) -> bool:
        return "secure" in self.attrs

    @property
    def http_only(self) -> bool:
        return "httponly" in self.attrs

    @property
    def same_site(self) -> str:
        return self.attrs.get("samesite", "").lower()

    @property
    def looks_like_session(self) -> bool:
        return bool(_SESSION_NAME.search(self.name))

    def redacted(self) -> str:
        """The cookie as evidence: name and attributes, value removed."""
        parts = [f"{self.name}=<redacted>"]
        for key, value in self.attrs.items():
            parts.append(f"{key}={value}" if value else key)
        return "; ".join(parts)


def parse_set_cookie(value: str) -> Cookie:
    pieces = value.split(";")
    name = pieces[0].split("=", 1)[0].strip()
    cookie = Cookie(name=name)
    for piece in pieces[1:]:
        piece = piece.strip()
        if not piece:
            continue
        key, _, attr_value = piece.partition("=")
        cookie.attrs[key.strip().lower()] = attr_value.strip()
    return cookie
