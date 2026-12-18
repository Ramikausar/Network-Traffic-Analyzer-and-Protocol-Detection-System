"""Non-destructive packet filtering and search (Phase 6).

This module implements a small, documented, Wireshark-inspired filter language.
It is intentionally **not** a full Wireshark display-filter parser and never
claims Wireshark compatibility. Supported protocol tokens match decoded protocol
layers only; port-based inferred hints stored in ``PacketRecord.inferred_protocol``
are never promoted to verified protocols by a protocol filter.

Filtering returns a new tuple of existing ``PacketRecord`` objects and never
modifies or removes the original captured packet data.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from engine.packet_record import PacketRecord

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class PacketFilterError(ValueError):
    """Base class for invalid user-supplied filter input."""


class FilterValueError(PacketFilterError):
    """Raised when a structured filter value or comparison value is invalid."""


class FilterSyntaxError(PacketFilterError):
    """Raised when a filter expression cannot be parsed or uses unsupported syntax."""


_PROTOCOL_ALIASES: dict[str, str] = {
    "tcp": "tcp",
    "udp": "udp",
    "dns": "dns",
    "http": "http",
    "https": "https/tls",
    "https/tls": "https/tls",
    "tls": "https/tls",
    "ssh": "ssh",
    "ftp": "ftp",
    "dhcp": "dhcp",
    "ntp": "ntp",
    "icmp": "icmp",
    "icmpv6": "icmpv6",
    "arp": "arp",
    "ipv4": "ipv4",
    "ipv6": "ipv6",
    "ethernet": "ethernet",
    "unknown": "unknown",
    "not_decoded": "not decoded",
    "not-decoded": "not decoded",
    "not decoded": "not decoded",
}

SUPPORTED_PROTOCOL_TOKENS: tuple[str, ...] = (
    "tcp",
    "udp",
    "dns",
    "http",
    "https",
    "tls",
    "ssh",
    "ftp",
    "dhcp",
    "ntp",
    "icmp",
    "icmpv6",
    "arp",
    "ipv4",
    "ipv6",
    "ethernet",
    "unknown",
    "not_decoded",
)

SUPPORTED_FILTER_FIELDS: tuple[str, ...] = (
    "ip.src",
    "ip.dst",
    "ip.addr",
    "tcp.port",
    "udp.port",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "frame.len",
    "proto",
    "protocol",
)

_IP_FIELDS = frozenset({"ip.src", "ip.dst", "ip.addr"})
_PORT_FIELDS = frozenset(
    {
        "tcp.port",
        "udp.port",
        "tcp.srcport",
        "tcp.dstport",
        "udp.srcport",
        "udp.dstport",
    }
)
_STRING_OPERATORS = ("==", "!=")
_PORT_OPERATORS = ("==", "!=")
_SIZE_OPERATORS = ("==", "!=", "<", "<=", ">", ">=")
_ALL_COMPARISON_OPS = frozenset({"==", "!=", "<", "<=", ">", ">="})
_FIELD_OPERATORS: dict[str, tuple[str, ...]] = {
    "ip.src": _STRING_OPERATORS,
    "ip.dst": _STRING_OPERATORS,
    "ip.addr": _STRING_OPERATORS,
    "tcp.port": _PORT_OPERATORS,
    "udp.port": _PORT_OPERATORS,
    "tcp.srcport": _PORT_OPERATORS,
    "tcp.dstport": _PORT_OPERATORS,
    "udp.srcport": _PORT_OPERATORS,
    "udp.dstport": _PORT_OPERATORS,
    "frame.len": _SIZE_OPERATORS,
    "proto": _STRING_OPERATORS,
    "protocol": _STRING_OPERATORS,
}
_STRUCTURAL_TOKENS = frozenset({"(", ")", "&&", "||", "!", "==", "!=", ">", ">=", "<", "<="})
_TOKEN_PATTERN = re.compile(r"&&|\|\||==|!=|>=|<=|[()!<>]|[^\s()!&|=<>]+")

FILTER_SYNTAX_HELP = """Supported simple filter expressions (not full Wireshark display-filter syntax):

Protocol shorthands:
  tcp, udp, dns, http, https (also tls or https/tls), ssh, ftp, dhcp, ntp,
  icmp, icmpv6, arp, ipv4, ipv6, ethernet, unknown, not_decoded

Field comparisons:
  ip.src == 192.168.1.10          ip.src != 10.0.0.5
  ip.dst == 8.8.8.8               ip.dst != 192.168.1.20
  ip.addr == 192.168.1.10         ip.addr == 2001:db8::1
  ip.addr != 10.0.0.0             ip.addr != 2001:db8::1
  tcp.port == 443                 tcp.port != 80
  udp.port == 53                  udp.dstport == 53
  tcp.srcport == 50000            tcp.dstport == 443
  udp.srcport == 53000            udp.dstport == 53
  frame.len >= 500                frame.len < 100
  frame.len == 42                 frame.len != 42
  proto == dns                    protocol != tcp

Logical operators and grouping:
  ! (NOT), && (AND), || (OR), and parentheses ( ... )
  Precedence: ! then && then ||, left-to-right within each level.
  Example: tcp && !(tcp.port == 443) && frame.len >= 100

Supported operators by field type:
  ip.src / ip.dst / ip.addr / proto / protocol: ==, !=
  tcp.port / udp.port / tcp.srcport / tcp.dstport / udp.srcport / udp.dstport: ==, !=
  frame.len: ==, !=, <, <=, >, >=

Semantics and limits:
  - Protocol shorthands match decoded protocol layers only. Port-based inferred
    hints (PacketRecord.inferred_protocol) are never treated as verified.
  - tcp / udp match transport layers; for example, tcp matches decoded TCP, HTTP,
    and HTTPS/TLS packets. tcp.port / udp.port require the matching transport.
  - IP fields accept exact IPv4 or IPv6 addresses only (no CIDR ranges or hostnames).
  - ip.addr != X means neither source nor destination equals X.
  - The filter expression is AND-combined with the structured Source IP,
    Destination IP, Protocol, Source Port, Destination Port, Min/Max Size, and
    Search Text controls.
  - Filtering is non-destructive: retained packets and their row numbers never change.
  - This is a documented educational subset, not Wireshark-compatible syntax.
"""


def normalize_protocol_token(token: str) -> str | None:
    """Return the canonical token for a supported protocol shorthand, or None."""
    cleaned = " ".join(str(token or "").strip().lower().split())
    return _PROTOCOL_ALIASES.get(cleaned)


def parse_optional_port(text: str, *, field_label: str = "Port") -> int | None:
    """Parse an optional TCP/UDP port text field (blank means no port filter)."""
    raw = str(text or "").strip()
    if not raw:
        return None
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise FilterValueError(
            f"{field_label} must be a whole number between 0 and 65535 (got '{raw}')."
        ) from exc
    if not 0 <= value <= 65535:
        raise FilterValueError(f"{field_label} must be between 0 and 65535 (got {value}).")
    return value


def parse_optional_packet_size(text: str, *, field_label: str = "Packet size") -> int | None:
    """Parse an optional packet-size text field (blank means no size bound)."""
    raw = str(text or "").strip()
    if not raw:
        return None
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise FilterValueError(
            f"{field_label} must be a whole number of bytes 0 or greater (got '{raw}')."
        ) from exc
    if value < 0:
        raise FilterValueError(f"{field_label} must be 0 or greater (got {value}).")
    return value


def _parse_user_ip(value: str, *, field_label: str) -> IPAddress:
    cleaned = str(value or "").strip()
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise FilterValueError(
            f"{field_label} must be a valid IPv4 or IPv6 address (got '{cleaned}'). "
            "CIDR ranges and hostnames are not supported."
        ) from exc


def _parse_record_ip(value: str) -> IPAddress | None:
    cleaned = str(value or "").strip()
    if not cleaned or cleaned == "—":
        return None
    cleaned = cleaned.split("%", 1)[0]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _validate_port_value(value: int | None, label: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise FilterValueError(f"{label} must be a whole number between 0 and 65535.")
    if not 0 <= value <= 65535:
        raise FilterValueError(f"{label} must be between 0 and 65535 (got {value}).")
    return value


def _validate_size_value(value: int | None, label: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise FilterValueError(f"{label} must be a whole number of bytes 0 or greater.")
    if value < 0:
        raise FilterValueError(f"{label} must be 0 or greater (got {value}).")
    return value


@dataclass(frozen=True, slots=True)
class FilterCriteria:
    """Validated-input criteria for structured filters, search, and an expression."""

    src_ip: str = ""
    dst_ip: str = ""
    protocol: str = ""
    src_port: int | None = None
    dst_port: int | None = None
    min_size: int | None = None
    max_size: int | None = None
    search_text: str = ""
    expression: str = ""

    @property
    def is_active(self) -> bool:
        return bool(
            self.src_ip.strip()
            or self.dst_ip.strip()
            or self.protocol.strip()
            or self.src_port is not None
            or self.dst_port is not None
            or self.min_size is not None
            or self.max_size is not None
            or self.search_text.strip()
            or self.expression.strip()
        )


def _canonical_record_protocol(name: str) -> str:
    normalized = normalize_protocol_token(str(name or ""))
    if normalized is not None:
        return normalized
    return " ".join(str(name or "").strip().lower().split())


def _packet_transport(record: PacketRecord) -> str:
    stack_lower = {str(layer).strip().lower() for layer in record.protocol_stack}
    if "tcp" in stack_lower:
        return "TCP"
    if "udp" in stack_lower:
        return "UDP"
    protocol = _canonical_record_protocol(record.protocol)
    if protocol in {"tcp", "http", "https/tls", "ssh", "ftp"}:
        return "TCP"
    if protocol in {"udp", "dns", "dhcp", "ntp"}:
        return "UDP"
    return "Other"


def _protocol_matches(record: PacketRecord, canonical_target: str) -> bool:
    """Match decoded layers/protocol only; never inferred port hints."""
    if canonical_target == "tcp":
        return _packet_transport(record) == "TCP"
    if canonical_target == "udp":
        return _packet_transport(record) == "UDP"
    if _canonical_record_protocol(record.protocol) == canonical_target:
        return True
    return any(_canonical_record_protocol(layer) == canonical_target for layer in record.protocol_stack)


def _search_haystack(record: PacketRecord) -> str:
    src_port = "" if record.src_port is None else str(record.src_port)
    dst_port = "" if record.dst_port is None else str(record.dst_port)
    src_endpoint = record.src_ip if record.src_port is None else f"{record.src_ip}:{record.src_port}"
    dst_endpoint = record.dst_ip if record.dst_port is None else f"{record.dst_ip}:{record.dst_port}"
    try:
        timestamp_text = f"{float(record.timestamp):.6f}"
    except (TypeError, ValueError):
        timestamp_text = str(record.timestamp)
    parts: list[str] = [
        str(record.index),
        f"#{record.index}",
        str(record.time_str),
        timestamp_text,
        str(record.src_ip),
        src_port,
        src_endpoint,
        str(record.dst_ip),
        dst_port,
        dst_endpoint,
        str(record.protocol),
        str(record.inferred_protocol),
        " ".join(str(layer) for layer in record.protocol_stack),
        str(record.protocol_confidence),
        str(record.tcp_flags),
        str(record.direction),
        str(record.interface_name),
        str(record.length),
        str(record.detection_reason),
        str(record.link_layer),
        "encrypted" if record.is_encrypted else "",
        "truncated" if record.is_truncated else "",
    ]
    if record.raw_bytes:
        # Latin-1 preserves a 1:1 byte-to-character view so printable ASCII
        # payloads (DNS names, HTTP requests, banners, etc.) are searchable.
        parts.append(record.raw_bytes.decode("latin-1", errors="ignore"))
    return " \n ".join(parts).casefold()


@dataclass(frozen=True, slots=True)
class _CompiledCriteria:
    src_ip: IPAddress | None
    dst_ip: IPAddress | None
    protocol: str | None
    src_port: int | None
    dst_port: int | None
    min_size: int | None
    max_size: int | None
    search_query: str

    @property
    def is_active(self) -> bool:
        return any(
            (
                self.src_ip is not None,
                self.dst_ip is not None,
                self.protocol is not None,
                self.src_port is not None,
                self.dst_port is not None,
                self.min_size is not None,
                self.max_size is not None,
                bool(self.search_query),
            )
        )

    def matches(self, record: PacketRecord) -> bool:
        if self.src_ip is not None and _parse_record_ip(record.src_ip) != self.src_ip:
            return False
        if self.dst_ip is not None and _parse_record_ip(record.dst_ip) != self.dst_ip:
            return False
        if self.protocol is not None and not _protocol_matches(record, self.protocol):
            return False
        if self.src_port is not None and record.src_port != self.src_port:
            return False
        if self.dst_port is not None and record.dst_port != self.dst_port:
            return False
        if self.min_size is not None and record.length < self.min_size:
            return False
        if self.max_size is not None and record.length > self.max_size:
            return False
        if self.search_query and self.search_query not in _search_haystack(record):
            return False
        return True


@dataclass(frozen=True, slots=True)
class _ProtocolNode:
    token: str


@dataclass(frozen=True, slots=True)
class _ComparisonNode:
    field: str
    operator: str
    value: Any


@dataclass(frozen=True, slots=True)
class _NotNode:
    child: _FilterNode


@dataclass(frozen=True, slots=True)
class _AndNode:
    left: _FilterNode
    right: _FilterNode


@dataclass(frozen=True, slots=True)
class _OrNode:
    left: _FilterNode
    right: _FilterNode


_FilterNode = _ProtocolNode | _ComparisonNode | _NotNode | _AndNode | _OrNode


@dataclass(frozen=True, slots=True)
class _Token:
    text: str
    position: int


def _tokenize(expression: str) -> list[_Token]:
    tokens: list[_Token] = []
    pos = 0
    length = len(expression)
    while pos < length:
        while pos < length and expression[pos].isspace():
            pos += 1
        if pos >= length:
            break
        match = _TOKEN_PATTERN.match(expression, pos)
        if match is None:
            bad = expression[pos]
            if bad in "&|=":
                hint = "Use '&&' for AND, '||' for OR, '!=' for not-equal, and '==' for equal."
            else:
                hint = "Remove or replace this character."
            raise FilterSyntaxError(
                f"Unsupported character '{bad}' at position {pos + 1}. {hint}"
            )
        text = match.group(0)
        tokens.append(_Token(text=text, position=pos + 1))
        pos = match.end()
    return tokens


class _ExpressionParser:
    def __init__(self, tokens: list[_Token], expression: str) -> None:
        self._tokens = tokens
        self._expression = expression
        self._pos = 0

    def parse(self) -> _FilterNode | None:
        if not self._tokens:
            return None
        node = self._parse_or()
        leftover = self._peek()
        if leftover is not None:
            raise FilterSyntaxError(
                f"Unexpected token '{leftover.text}' at position {leftover.position} after a complete "
                "condition. Use '&&' or '||' to combine conditions."
            )
        return node

    def _peek(self) -> _Token | None:
        if self._pos < len(self._tokens):
            return self._tokens[self._pos]
        return None

    def _advance(self) -> _Token:
        token = self._peek()
        if token is None:
            raise FilterSyntaxError(
                "Unexpected end of filter expression; expected a protocol shorthand, field comparison, or '('."
            )
        self._pos += 1
        return token

    def _parse_or(self) -> _FilterNode:
        node = self._parse_and()
        while True:
            token = self._peek()
            if token is None or token.text != "||":
                break
            self._advance()
            right = self._parse_and()
            node = _OrNode(node, right)
        return node

    def _parse_and(self) -> _FilterNode:
        node = self._parse_not()
        while True:
            token = self._peek()
            if token is None or token.text != "&&":
                break
            self._advance()
            right = self._parse_not()
            node = _AndNode(node, right)
        return node

    def _parse_not(self) -> _FilterNode:
        token = self._peek()
        if token is not None and token.text == "!":
            self._advance()
            return _NotNode(self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> _FilterNode:
        token = self._peek()
        if token is None:
            raise FilterSyntaxError(
                "Unexpected end of filter expression; expected a protocol shorthand, field comparison, or '('."
            )
        if token.text == "(":
            open_token = self._advance()
            next_token = self._peek()
            if next_token is not None and next_token.text == ")":
                raise FilterSyntaxError(
                    f"Empty parentheses '()' at position {next_token.position} do not form a condition."
                )
            if next_token is None:
                raise FilterSyntaxError(
                    f"Missing closing ')' for '(' at position {open_token.position}."
                )
            node = self._parse_or()
            closing = self._peek()
            if closing is None or closing.text != ")":
                found = (
                    "end of expression"
                    if closing is None
                    else f"'{closing.text}' at position {closing.position}"
                )
                raise FilterSyntaxError(
                    f"Missing closing ')' for '(' at position {open_token.position}; found {found}."
                )
            self._advance()
            return node
        if token.text in _STRUCTURAL_TOKENS:
            raise FilterSyntaxError(
                f"Unexpected token '{token.text}' at position {token.position}; expected a protocol "
                "shorthand, field comparison, '!', or '('."
            )

        field_token = self._advance()
        field_name = field_token.text.lower()
        next_token = self._peek()

        if field_name in SUPPORTED_FILTER_FIELDS:
            if next_token is None:
                raise FilterSyntaxError(
                    f"Expected a comparison operator after '{field_token.text}' at position "
                    f"{field_token.position}."
                )
            if next_token.text not in _ALL_COMPARISON_OPS:
                raise FilterSyntaxError(
                    f"Expected a comparison operator after '{field_token.text}' at position "
                    f"{field_token.position}; found '{next_token.text}'."
                )
            operator_token = self._advance()
            allowed_ops = _FIELD_OPERATORS[field_name]
            if operator_token.text not in allowed_ops:
                raise FilterSyntaxError(
                    f"Operator '{operator_token.text}' is not supported for '{field_name}'. "
                    f"Supported operators: {', '.join(allowed_ops)}."
                )
            value_token = self._peek()
            if value_token is None:
                raise FilterSyntaxError(
                    f"Expected a value after '{operator_token.text}' for '{field_name}' at end of expression."
                )
            if value_token.text in _STRUCTURAL_TOKENS:
                raise FilterSyntaxError(
                    f"Expected a value after '{operator_token.text}' for '{field_name}'; found "
                    f"'{value_token.text}' at position {value_token.position}."
                )
            self._advance()
            return _build_comparison(field_name, operator_token.text, value_token.text)

        if next_token is not None and next_token.text in _ALL_COMPARISON_OPS:
            raise FilterSyntaxError(
                f"Unsupported filter field '{field_token.text}' at position {field_token.position}. "
                f"Supported fields: {', '.join(SUPPORTED_FILTER_FIELDS)}."
            )

        canonical = normalize_protocol_token(field_token.text)
        if canonical is None:
            raise FilterSyntaxError(
                f"Unsupported protocol shorthand or field '{field_token.text}' at position "
                f"{field_token.position}. Supported shorthands: "
                f"{', '.join(SUPPORTED_PROTOCOL_TOKENS)}. Supported fields: "
                f"{', '.join(SUPPORTED_FILTER_FIELDS)}."
            )
        return _ProtocolNode(canonical)


def _build_comparison(field_name: str, operator: str, raw_value: str) -> _ComparisonNode:
    value_text = raw_value.strip()
    if field_name in _IP_FIELDS:
        try:
            parsed_ip = _parse_user_ip(value_text, field_label=f"Value for '{field_name}'")
        except FilterValueError as exc:
            raise FilterSyntaxError(str(exc)) from exc
        return _ComparisonNode(field_name, operator, parsed_ip)
    if field_name in {"proto", "protocol"}:
        canonical = normalize_protocol_token(value_text)
        if canonical is None:
            raise FilterSyntaxError(
                f"Unsupported protocol '{value_text}' for '{field_name}'. Supported protocol "
                f"shorthands: {', '.join(SUPPORTED_PROTOCOL_TOKENS)}."
            )
        return _ComparisonNode("proto", operator, canonical)
    if field_name in _PORT_FIELDS:
        try:
            port = int(value_text, 10)
        except ValueError as exc:
            raise FilterSyntaxError(
                f"Invalid port '{value_text}' for '{field_name}'. Ports must be whole numbers "
                "between 0 and 65535."
            ) from exc
        if not 0 <= port <= 65535:
            raise FilterSyntaxError(
                f"Invalid port {port} for '{field_name}'. Ports must be between 0 and 65535."
            )
        return _ComparisonNode(field_name, operator, port)
    if field_name == "frame.len":
        try:
            size = int(value_text, 10)
        except ValueError as exc:
            raise FilterSyntaxError(
                f"Invalid packet size '{value_text}' for 'frame.len'. Sizes must be whole "
                "numbers of bytes 0 or greater."
            ) from exc
        if size < 0:
            raise FilterSyntaxError(
                f"Invalid packet size {size} for 'frame.len'. Sizes must be 0 or greater."
            )
        return _ComparisonNode(field_name, operator, size)
    raise FilterSyntaxError(f"Unsupported filter field '{field_name}'.")


def _ports_for_field(record: PacketRecord, field_name: str) -> tuple[int, ...] | None:
    if field_name.startswith("tcp."):
        if _packet_transport(record) != "TCP":
            return None
    elif field_name.startswith("udp."):
        if _packet_transport(record) != "UDP":
            return None

    if field_name in {"tcp.port", "udp.port"}:
        ports: list[int] = []
        if record.src_port is not None:
            ports.append(int(record.src_port))
        if record.dst_port is not None:
            ports.append(int(record.dst_port))
        return tuple(ports) if ports else None
    if field_name in {"tcp.srcport", "udp.srcport"}:
        return None if record.src_port is None else (int(record.src_port),)
    if field_name in {"tcp.dstport", "udp.dstport"}:
        return None if record.dst_port is None else (int(record.dst_port),)
    return None


def _compare(node: _ComparisonNode, record: PacketRecord) -> bool:
    field_name = node.field
    operator = node.operator
    value = node.value

    if field_name in _IP_FIELDS:
        src_ip = _parse_record_ip(record.src_ip)
        dst_ip = _parse_record_ip(record.dst_ip)
        if field_name == "ip.src":
            matched = src_ip == value
        elif field_name == "ip.dst":
            matched = dst_ip == value
        else:
            matched = (src_ip == value) or (dst_ip == value)
        return matched if operator == "==" else not matched

    if field_name == "proto":
        matched = _protocol_matches(record, str(value))
        return matched if operator == "==" else not matched

    if field_name in _PORT_FIELDS:
        ports = _ports_for_field(record, field_name)
        if ports is None:
            return False
        matched = any(port == int(value) for port in ports)
        return matched if operator == "==" else not matched

    if field_name == "frame.len":
        length = int(record.length)
        target = int(value)
        if operator == "==":
            return length == target
        if operator == "!=":
            return length != target
        if operator == "<":
            return length < target
        if operator == "<=":
            return length <= target
        if operator == ">":
            return length > target
        if operator == ">=":
            return length >= target
    return False


def _evaluate(node: _FilterNode, record: PacketRecord) -> bool:
    if isinstance(node, _ProtocolNode):
        return _protocol_matches(record, node.token)
    if isinstance(node, _ComparisonNode):
        return _compare(node, record)
    if isinstance(node, _NotNode):
        return not _evaluate(node.child, record)
    if isinstance(node, _AndNode):
        return _evaluate(node.left, record) and _evaluate(node.right, record)
    if isinstance(node, _OrNode):
        return _evaluate(node.left, record) or _evaluate(node.right, record)
    return False


@dataclass(frozen=True, slots=True)
class PacketFilter:
    """Validated, reusable, non-destructive filter over ``PacketRecord`` objects."""

    criteria: FilterCriteria
    _spec: _CompiledCriteria = field(repr=False, compare=False)
    _expression_ast: _FilterNode | None = field(repr=False, compare=False)

    @property
    def is_active(self) -> bool:
        return self._spec.is_active or self._expression_ast is not None

    def matches(self, record: PacketRecord) -> bool:
        if not self._spec.matches(record):
            return False
        if self._expression_ast is not None and not _evaluate(self._expression_ast, record):
            return False
        return True

    def apply(self, packets: Iterable[PacketRecord]) -> tuple[PacketRecord, ...]:
        """Return matching records in their original order without mutating input."""
        return tuple(record for record in packets if self.matches(record))


def build_packet_filter(criteria: FilterCriteria | None = None) -> PacketFilter:
    """Validate and compile structured filters, search text, and the expression.

    Raises:
        FilterValueError: invalid IP, port, size, protocol, or size range.
        FilterSyntaxError: invalid or unsupported filter expression syntax.
    """
    criteria = criteria or FilterCriteria()

    src_text = criteria.src_ip.strip()
    dst_text = criteria.dst_ip.strip()
    src_ip = _parse_user_ip(src_text, field_label="Source IP filter") if src_text else None
    dst_ip = _parse_user_ip(dst_text, field_label="Destination IP filter") if dst_text else None

    protocol_text = criteria.protocol.strip()
    protocol: str | None = None
    if protocol_text:
        protocol = normalize_protocol_token(protocol_text)
        if protocol is None:
            raise FilterValueError(
                f"Unsupported protocol '{protocol_text}'. Supported protocol shorthands: "
                f"{', '.join(SUPPORTED_PROTOCOL_TOKENS)}."
            )

    src_port = _validate_port_value(criteria.src_port, "Source port")
    dst_port = _validate_port_value(criteria.dst_port, "Destination port")
    min_size = _validate_size_value(criteria.min_size, "Minimum packet size")
    max_size = _validate_size_value(criteria.max_size, "Maximum packet size")
    if min_size is not None and max_size is not None and min_size > max_size:
        raise FilterValueError(
            f"Minimum packet size ({min_size}) cannot be greater than maximum packet size ({max_size})."
        )

    search_query = criteria.search_text.strip().casefold()
    expression = criteria.expression.strip()
    tokens = _tokenize(expression) if expression else []
    expression_ast = _ExpressionParser(tokens, expression).parse() if expression else None

    spec = _CompiledCriteria(
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        min_size=min_size,
        max_size=max_size,
        search_query=search_query,
    )
    normalized_criteria = FilterCriteria(
        src_ip=src_text,
        dst_ip=dst_text,
        protocol=protocol or "",
        src_port=src_port,
        dst_port=dst_port,
        min_size=min_size,
        max_size=max_size,
        search_text=criteria.search_text.strip(),
        expression=expression,
    )
    return PacketFilter(
        criteria=normalized_criteria,
        _spec=spec,
        _expression_ast=expression_ast,
    )


def filter_packets(
    packets: Iterable[PacketRecord],
    criteria: FilterCriteria | None = None,
) -> tuple[PacketRecord, ...]:
    """Convenience wrapper: compile criteria and return matching records."""
    return build_packet_filter(criteria).apply(packets)
