"""LDAP filter injection in the corporate login lookup.

The employee portal finds the user to log in with the LDAP filter
``"(&(uid=" + username + ")(objectClass=person))"``. Because the username is
pasted in unescaped, ``*`` matches every employee (so one request sprays one
password across the whole directory, past the per-username lockout) and
``svc-backup))(|(uid=*`` closes the filter early so that, on directory
servers that ignore text after the first complete filter, a service account
(which must never log in interactively) skips the ``objectClass=person`` check.

The fix escapes the username as RFC 4515 requires (``*`` ``(`` ``)`` ``\\``
and NUL become ``\\2a`` ``\\28`` ``\\29`` ``\\5c`` ``\\00``), so it can only
ever be a literal value, and requires the search to return exactly one entry.
A tiny filter evaluator (``&``, ``|``, ``=`` and ``*`` only) stands in for the
directory server.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

# Low on purpose so the tests are fast; production uses 600,000+ (OWASP).
DEMO_PBKDF2_ITERATIONS = 1_000
WILDCARD = "*"
ESCAPE_CHAR = "\\"
HEX_ESCAPE_LENGTH = 2
HEX_DIGITS = "0123456789abcdefABCDEF"
# RFC 4515 section 3: these must be written as a backslash + two hex digits.
# escape_filter_value maps each input character once, so a "\" it adds is
# never escaped again.
RFC4515_ESCAPES = {"\\": "\\5c", "*": "\\2a", "(": "\\28", ")": "\\29", "\0": "\\00"}


class FilterSyntaxError(ValueError):
    """The filter string is not a valid (subset of an) LDAP filter."""


class LoginFailed(Exception):
    """Wrong username/password, or the username did not match exactly one user."""


# ---------------------------------------------------------------- directory --
@dataclass
class Entry:
    attributes: dict[str, list[str]]
    salt: bytes = b""
    password_hash: bytes = b""

    def values(self, attribute: str) -> list[str]:
        """Attribute names are case-insensitive in LDAP."""
        for name, values in self.attributes.items():
            if name.lower() == attribute.lower():
                return values
        return []


def hash_password(password: str, salt: bytes) -> bytes:
    """Slow salted hash, as a directory would store it."""
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, DEMO_PBKDF2_ITERATIONS)


def password_matches(entry: Entry, password: str) -> bool:
    """Constant-time comparison of the password against the stored hash."""
    return hmac.compare_digest(hash_password(password, entry.salt), entry.password_hash)


@dataclass
class FakeDirectory:
    entries: list[Entry] = field(default_factory=list)
    # Some servers and client libraries evaluate only the first complete
    # filter and silently drop the rest; True models that lenient behaviour.
    ignores_trailing_text: bool = False

    def search(self, filter_text: str) -> list[Entry]:
        """Return every entry the filter matches, like an LDAP subtree search."""
        tree = parse_filter(filter_text, self.ignores_trailing_text)
        matches = []
        for entry in self.entries:
            if evaluate(tree, entry):
                matches.append(entry)
        return matches


# ------------------------------------------------------- filter evaluator --
def parse_filter(text: str, ignore_trailing_text: bool = False) -> tuple:
    """Parse a filter string; trailing characters are an error unless ignored."""
    node, position = parse_node(text, 0)
    if position != len(text) and not ignore_trailing_text:
        raise FilterSyntaxError(f"unexpected text after filter: {text[position:]!r}")
    return node


def parse_node(text: str, position: int) -> tuple[tuple, int]:
    """Parse one '(...)' starting at position; return (node, next position)."""
    if position >= len(text) or text[position] != "(":
        raise FilterSyntaxError(f"expected '(' at {position}")
    position += 1
    if position < len(text) and text[position] in "&|":
        operator = "and" if text[position] == "&" else "or"
        children = []
        position += 1
        while position < len(text) and text[position] == "(":
            child, position = parse_node(text, position)
            children.append(child)
        node: tuple = (operator, children)
    else:
        end = text.find(")", position)
        if end == -1:
            raise FilterSyntaxError("missing ')'")
        node = parse_comparison(text[position:end])
        position = end
    if position >= len(text) or text[position] != ")":
        raise FilterSyntaxError(f"expected ')' at {position}")
    return node, position + 1


def parse_comparison(item: str) -> tuple:
    """'attr=value' -> ('match', attr, segments); '*' splits the segments."""
    attribute, equals, raw_value = item.partition("=")
    if not equals or not attribute or "(" in raw_value:
        raise FilterSyntaxError(f"bad comparison: {item!r}")
    return ("match", attribute, decode_value_segments(raw_value))


def decode_value_segments(raw_value: str) -> list[str]:
    """Split on unescaped '*' and decode '\\XX' escapes inside each segment."""
    segments = []
    current = bytearray()
    index = 0
    while index < len(raw_value):
        character = raw_value[index]
        if character == WILDCARD:
            segments.append(decode_segment(current))
            current = bytearray()
        elif character == ESCAPE_CHAR:
            hex_digits = raw_value[index + 1:index + 1 + HEX_ESCAPE_LENGTH]
            # int() alone would also accept "a", "+1" or " 1".
            if len(hex_digits) != HEX_ESCAPE_LENGTH or not all(
                    digit in HEX_DIGITS for digit in hex_digits):
                raise FilterSyntaxError(f"bad escape: {hex_digits!r}")
            current.append(int(hex_digits, 16))
            index += HEX_ESCAPE_LENGTH
        else:
            current.extend(character.encode("utf-8"))
        index += 1
    segments.append(decode_segment(current))
    return segments


def decode_segment(raw_bytes: bytearray) -> str:
    """Escapes produce bytes; they must form valid UTF-8 text."""
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise FilterSyntaxError("escaped bytes are not valid UTF-8") from None


def value_matches(value: str, segments: list[str]) -> bool:
    """Case-insensitive equality (one segment) or wildcard match (several)."""
    value = value.lower()
    lowered = [segment.lower() for segment in segments]
    if len(lowered) == 1:
        return value == lowered[0]
    # Wildcard: value starts with the first piece, ends with the last, and
    # contains the middle pieces in order, without overlapping.
    initial, middle, final = lowered[0], lowered[1:-1], lowered[-1]
    if not value.startswith(initial) or len(value) < len(initial) + len(final):
        return False
    position = len(initial)
    for piece in middle:
        found = value.find(piece, position, len(value) - len(final))
        if found == -1:
            return False
        position = found + len(piece)
    return value.endswith(final)


def evaluate(node: tuple, entry: Entry) -> bool:
    """True if the entry satisfies the parsed filter."""
    kind = node[0]
    if kind == "and":
        return all(evaluate(child, entry) for child in node[1])
    if kind == "or":
        return any(evaluate(child, entry) for child in node[1])
    _, attribute, segments = node
    for value in entry.values(attribute):
        if value_matches(value, segments):
            return True
    return False


# -------------------------------------------------------------------- login --
def naive_login(directory: FakeDirectory, username: str, password: str) -> str:
    """ORIGINAL: pastes the username into the filter; any match may log in."""
    filter_text = "(&(uid=" + username + ")(objectClass=person))"
    for entry in directory.search(filter_text):
        if password_matches(entry, password):
            return entry.values("uid")[0]
    raise LoginFailed("invalid credentials")


def escape_filter_value(value: str) -> str:
    """RFC 4515 escaping: the result can only ever be a literal value."""
    escaped = []
    for character in value:
        escaped.append(RFC4515_ESCAPES.get(character, character))
    return "".join(escaped)


def login(directory: FakeDirectory, username: str, password: str) -> str:
    """FIX: escape the username and require exactly one matching entry."""
    if not username:
        raise LoginFailed("invalid credentials")
    filter_text = "(&(uid=" + escape_filter_value(username) + ")(objectClass=person))"
    matches = directory.search(filter_text)
    # uid is meant to be unique; anything else is a data problem or an
    # attack, and guessing which entry was meant is never safe.
    if len(matches) != 1:
        raise LoginFailed("invalid credentials")
    entry = matches[0]
    if not password_matches(entry, password):
        raise LoginFailed("invalid credentials")
    return entry.values("uid")[0]
