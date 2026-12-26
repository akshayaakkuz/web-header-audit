"""Parse saved HTTP response heads.

Accepts the output of ``curl -sI``, ``curl -si`` (body is ignored) and
``curl -v`` (lines prefixed with ``< ``). When redirects were followed the
input holds several responses; all of them are returned in order.
"""

from __future__ import annotations

import re
from typing import List

from .model import Response

_STATUS = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})\b.*$")
_HEADER = re.compile(r"^([!#$%&'*+\-.^_`|~0-9A-Za-z]+):[ \t]*(.*)$")


class ParseError(ValueError):
    pass


def parse_responses(text: str) -> List[Response]:
    responses: List[Response] = []
    current = None
    in_body = False
    for raw in text.splitlines():
        line = raw.rstrip("\r")
        if line.startswith("< "):
            line = line[2:]
        elif line == "<":
            line = ""
        elif line[:2] in ("> ", "* ", "{ ", "} "):
            continue  # request lines and curl -v chatter

        status = _STATUS.match(line)
        if status:
            current = Response(status=int(status.group(1)), status_line=line.strip())
            responses.append(current)
            in_body = False
            continue
        if current is None or in_body:
            continue
        if not line.strip():
            in_body = True  # blank line ends the head; skip until next status line
            continue
        if line[0] in " \t" and current.headers:
            # obsolete line folding: join onto the previous header value
            name, value = current.headers[-1]
            current.headers[-1] = (name, (value + " " + line.strip()).strip())
            continue
        header = _HEADER.match(line)
        if header:
            current.headers.append((header.group(1), header.group(2).strip()))

    if not responses:
        raise ParseError("no HTTP status line found (expected output of `curl -sI URL`)")
    return responses
