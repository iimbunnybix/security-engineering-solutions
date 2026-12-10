"""HTTP request smuggling: proxy and backend disagree on where a request ends.

The edge proxy blocked any request for /admin/... and forwarded the rest to
the app server over a shared keep-alive connection. The proxy found the end
of each request with Content-Length; the app server, following the HTTP
spec, used Transfer-Encoding: chunked when it was present. An attacker sent
one request carrying both headers. The proxy saw a harmless POST /search;
the app server saw that POST end early and parsed the leftover body bytes as
a second request, GET /admin/..., which never went through the proxy's
check. The fix makes request framing strict: a request with both headers,
conflicting Content-Lengths or any Transfer-Encoding other than exactly
"chunked" is rejected and the connection closed.
"""
from __future__ import annotations

from dataclasses import dataclass

CRLF = b"\r\n"
HEAD_END = b"\r\n\r\n"
BLOCKED_PREFIX = "/admin"


class BadRequest(Exception):
    """Ambiguous or malformed framing: answer 400 and close the connection."""


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    headers: list[tuple[str, str]]
    body: bytes
    end: int  # offset in the stream just after this request


def parse_head(stream: bytes, start: int) -> tuple[str, str, list[tuple[str, str]], int]:
    """Parse the request line and headers; return (method, path, headers, body start)."""
    head_end = stream.find(HEAD_END, start)
    if head_end == -1:
        raise BadRequest("incomplete request head")
    lines = stream[start:head_end].decode("latin-1").split("\r\n")
    method, path, _version = lines[0].split(" ", 2)
    headers = []
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers.append((name.strip().lower(), value.strip()))
    return method, path, headers, head_end + len(HEAD_END)


def header_values(headers: list[tuple[str, str]], name: str) -> list[str]:
    """Every value of a header (there may be several copies)."""
    return [value for header_name, value in headers if header_name == name]


def read_chunked(stream: bytes, position: int) -> tuple[bytes, int]:
    """Decode a chunked body; return (body, offset after the final chunk)."""
    body = b""
    while True:
        line_end = stream.find(CRLF, position)
        if line_end == -1:
            raise BadRequest("incomplete chunk size line")
        size = int(stream[position:line_end].split(b";")[0], 16)
        position = line_end + len(CRLF)
        if size == 0:
            # The last chunk is followed by an empty line (no trailers here).
            return body, position + len(CRLF)
        body += stream[position:position + size]
        position += size + len(CRLF)


def read_fixed(stream: bytes, position: int, length: int) -> tuple[bytes, int]:
    """Read exactly ``length`` body bytes."""
    if position + length > len(stream):
        raise BadRequest("body shorter than Content-Length")
    return stream[position:position + length], position + length


# --------------------------------------------------------------------------
# ORIGINAL: two parsers with different framing rules
# --------------------------------------------------------------------------

def proxy_framing(stream: bytes, start: int) -> Request:
    """The proxy's parser: Content-Length only, Transfer-Encoding ignored."""
    method, path, headers, body_start = parse_head(stream, start)
    lengths = header_values(headers, "content-length")
    length = int(lengths[0]) if lengths else 0
    body, end = read_fixed(stream, body_start, length)
    return Request(method, path, headers, body, end)


def backend_framing(stream: bytes, start: int) -> Request:
    """The app server's parser: chunked wins over Content-Length (RFC 9112)."""
    method, path, headers, body_start = parse_head(stream, start)
    if any("chunked" in value.lower() for value in header_values(headers, "transfer-encoding")):
        body, end = read_chunked(stream, body_start)
    else:
        lengths = header_values(headers, "content-length")
        body, end = read_fixed(stream, body_start, int(lengths[0]) if lengths else 0)
    return Request(method, path, headers, body, end)


# --------------------------------------------------------------------------
# FIX: one strict framing rule that refuses ambiguity
# --------------------------------------------------------------------------

def strict_framing(stream: bytes, start: int) -> Request:
    """Frame a request only when there is exactly one reading of its length."""
    method, path, headers, body_start = parse_head(stream, start)
    # Transfer-coding names are case-insensitive, so compare in lower case.
    encodings = [value.lower() for value in header_values(headers, "transfer-encoding")]
    lengths = header_values(headers, "content-length")
    if encodings and lengths:
        raise BadRequest("both Transfer-Encoding and Content-Length")
    if encodings:
        # "chunked ", "xchunked", "chunked, identity" or two TE headers are
        # read differently by different servers; accept only the plain form.
        if encodings != ["chunked"]:
            raise BadRequest(f"unsupported Transfer-Encoding {encodings!r}")
        body, end = read_chunked(stream, body_start)
        return Request(method, path, headers, body, end)
    if len(set(lengths)) > 1:
        raise BadRequest("conflicting Content-Length headers")
    length_text = lengths[0] if lengths else "0"
    if not length_text.isdigit():
        raise BadRequest(f"invalid Content-Length {length_text!r}")
    body, end = read_fixed(stream, body_start, int(length_text))
    return Request(method, path, headers, body, end)


def proxy_forward(stream: bytes, framing) -> tuple[bytes, list[str]]:
    """Run the edge proxy over one client connection.

    Returns (bytes forwarded to the backend, paths the proxy blocked).
    On BadRequest the proxy stops: it would answer 400 and close.
    """
    forwarded = b""
    blocked = []
    position = 0
    while position < len(stream):
        try:
            request = framing(stream, position)
        except BadRequest:
            break
        if request.path.startswith(BLOCKED_PREFIX):
            blocked.append(request.path)
        else:
            forwarded += stream[position:request.end]
        position = request.end
    return forwarded, blocked


def backend_paths(forwarded: bytes, framing) -> list[str]:
    """Paths the app server executes from the bytes it was sent."""
    paths = []
    position = 0
    while position < len(forwarded):
        request = framing(forwarded, position)
        paths.append(request.path)
        position = request.end
    return paths


def naive_pipeline(stream: bytes) -> list[str]:
    """Original deployment: CL-only proxy in front of a chunked-first backend."""
    forwarded, _ = proxy_forward(stream, proxy_framing)
    return backend_paths(forwarded, backend_framing)


def fixed_pipeline(stream: bytes) -> list[str]:
    """Fixed deployment: the proxy frames strictly before forwarding anything."""
    forwarded, _ = proxy_forward(stream, strict_framing)
    return backend_paths(forwarded, backend_framing)
