"""Parse a conservative DNS blocklist subset, without resolving any names.

Rules represent domain identities for validation. They do not encode how a
particular filtering engine matches subdomains or applies exceptions.
"""

import re
from dataclasses import dataclass
from ipaddress import ip_address


@dataclass(frozen=True, slots=True)
class Rule:
    domain: str
    allow: bool = False


@dataclass(frozen=True, slots=True)
class Problem:
    code: str
    severity: str
    message: str


_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")
_HEADER = re.compile(r"\[[A-Za-z][A-Za-z0-9_. +\-]*\]")
_INLINE_COMMENT = re.compile(r"[ \t]#")
_COSMETIC = re.compile(r"#@?(?:#|[?%$]#)")
_HEADING = re.compile(r"#{2,}(?:[ \t]|$)")
_SINKS = {"0.0.0.0", "127.0.0.1", "::", "::1", "0", "255.255.255.255"}
_LOCAL_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "localhost4",
    "localhost4.localdomain4",
    "localhost6",
    "localhost6.localdomain6",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-mcastprefix",
    "ip6-localnet",
}

_BAD_CHARACTER = Problem("invalid-character", "error", "Remove embedded control characters.")
_BAD_DOMAIN = Problem("invalid-domain", "error", "Expected an ASCII hostname or valid punycode.")
_BAD_HOSTS = Problem("invalid-hosts", "error", "Expected an IP marker followed by valid hostnames.")
_BAD_RULE = Problem("invalid-rule", "error", "Incomplete or malformed filter rule.")
_UNSUPPORTED = Problem("unsupported-rule", "warning", "Skipped unsupported filter syntax.")
_REDIRECT = Problem("hosts-redirect", "warning", "Skipped a mapping to a non-blocking address.")


def normalize_domain(text: str) -> str:
    """Validate a DNS hostname and normalize ASCII case and a single root dot."""
    if not text.isascii():
        raise ValueError("Expected an ASCII hostname.")
    domain = text.removesuffix(".").lower()
    if not 1 <= len(domain) <= 253:
        raise ValueError("Invalid hostname length.")
    labels = domain.split(".")
    if labels[-1].isdigit() or re.fullmatch(r"0x[0-9a-f]+", labels[-1]):
        raise ValueError("A hostname cannot end in an address number.")
    for label in labels:
        if not _LABEL.fullmatch(label):
            raise ValueError("Invalid DNS label.")
        if label.startswith("xn--"):
            # Use the standard library's conservative IDNA subset. Never map
            # Unicode input to a potentially different ASCII hostname.
            try:
                decoded = label.encode("ascii").decode("idna")
                if decoded.encode("idna").decode("ascii") != label:
                    raise ValueError
            except ValueError:
                raise ValueError("Invalid or non-round-tripping punycode.") from None
    return domain


def _one(name: str, allow: bool = False) -> tuple[list[Rule], list[Problem]]:
    try:
        return [Rule(normalize_domain(name), allow)], []
    except ValueError:
        return [], [_BAD_DOMAIN]


def _hosts(fields: list[str]) -> tuple[list[Rule], list[Problem]]:
    marker, *names = fields
    if not names or "%" in marker:
        return [], [_BAD_HOSTS]
    try:
        if marker not in _SINKS:
            ip_address(marker)
        # Validate the entire row before returning anything. A malformed
        # alias must not turn a partially understood line into a valid rule.
        normalized = [normalize_domain(name) for name in names]
    except ValueError:
        return [], [_BAD_HOSTS]
    rules = [Rule(name) for name in normalized if name not in _LOCAL_HOSTS]
    if rules and marker not in _SINKS:
        return [], [_REDIRECT]
    return rules, []


def parse_line(text: str) -> tuple[list[Rule], list[Problem]]:
    """Return all rules on one physical line, or a fixed, input-free diagnostic."""
    line = text.removesuffix("\n").removesuffix("\r").strip(" \t")
    if _CONTROL.search(line):
        return [], [_BAD_CHARACTER]
    if not line or _HEADER.fullmatch(line) or _HEADING.match(line):
        return [], []
    if line.startswith("!#") or _COSMETIC.match(line):
        return [], [_UNSUPPORTED]
    if line.startswith(("#", "!", ";")):
        return [], []

    # Only a whitespace-delimited hash starts a trailing comment. In
    # particular, example.org##selector is not a rule blocking example.org.
    comment = _INLINE_COMMENT.search(line)
    if comment:
        marker = comment.start() + 1
        if _COSMETIC.match(line, marker) and not _HEADING.match(line, marker):
            return [], [_UNSUPPORTED]
        line = line[: comment.start()].rstrip(" \t")
    if not line.isascii():
        return [], [_BAD_DOMAIN]

    if line.startswith(("||", "@@||")):
        allow = line.startswith("@@")
        body = line[4:] if allow else line[2:]
        if any(char in body for char in "$*/:?#|"):
            return [], [_UNSUPPORTED]
        if not body.endswith("^") or body.count("^") != 1 or body == "^":
            return [], [_BAD_RULE]
        return _one(body[:-1], allow)

    # A recognizable hosts row with a stray URL or comma in an alias is a
    # malformed row, even if the other tokens resemble another rule format.
    fields = line.split()
    if fields[0] in _SINKS:
        return _hosts(fields)

    if "," in line:
        fields = [field.strip(" \t") for field in line.split(",")]
        if fields[0].upper() not in {"DOMAIN", "DOMAIN-SUFFIX"}:
            return [], [_UNSUPPORTED]
        if len(fields) != 3 or not all(fields):
            return [], [_BAD_RULE]
        if fields[2].lower() != "reject":
            return [], [_UNSUPPORTED]
        return _one(fields[1])

    if any(char in line for char in "$*/?#|@^"):
        return [], [_UNSUPPORTED]
    if len(fields) > 1:
        return _hosts(fields)
    return _one(line)
