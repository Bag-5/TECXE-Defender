"""Phase 59: safe, parameterized threat-hunting query language.

No raw SQL ever reaches the database. The parser accepts a bounded filter
expression (fields, comparison operators, AND/OR, parentheses) followed by
optional aggregation stages::

    category = process AND payload.name contains "powershell" since:24h
    category = network | stats count by payload.remote_ip | sort -count | limit 20

Every value becomes a bound SQLAlchemy parameter; every field is checked
against a whitelist. Payload keys are addressed as ``payload.<key>``.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import Select, and_, cast, func, not_, or_, select
from sqlalchemy.orm import Session

from tecxe_api.core.errors import BadRequestError
from tecxe_api.db.base import as_utc
from tecxe_api.models import Endpoint, Event

MAX_QUERY_CHARS = 2000
MAX_TERMS = 30
MAX_LIMIT = 1000
DEFAULT_LIMIT = 100
MAX_AGG_FIELDS = 5

_DIRECT_FIELDS = {
    "event_type": Event.event_type,
    "source": Event.source,
    "category": Event.category,
    "event_id": Event.event_id,
    "endpoint_id": Event.endpoint_id,
    "hostname": Endpoint.hostname,
    "occurred_at": Event.occurred_at,
    "agent_version": Endpoint.os_name,
    "os_name": Endpoint.os_name,
}
_AGG_FUNCS = {"count", "sum", "avg", "min", "max"}
_SORT_DIRS = {"asc", "desc"}

_TOKEN_RE = re.compile(
    r"""
    \s*(?:
      (?P<op>>=|<=|!=|=|>|<|\(|\)|,|\|)
      |(?P<string>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')
      |(?P<word>[A-Za-z0-9_.\-:+@/\[\]]+)
    )
    """,
    re.VERBOSE,
)
_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_PAYLOAD_KEY_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
_FORBIDDEN_RE = re.compile(r"(;|--|/\*|\*/|\x00)")


@dataclass
class _Token:
    kind: str  # op | string | word
    value: str


def _tokenize(text: str) -> list[_Token]:
    tokens: list[_Token] = []
    position = 0
    length = len(text)
    while position < length:
        match = _TOKEN_RE.match(text, position)
        if match is None:
            raise BadRequestError(
                "Query syntax error: unexpected character.",
                details={"position": position},
            )
        position = match.end()
        if match.lastgroup == "op":
            tokens.append(_Token("op", match.group("op")))
        elif match.lastgroup == "string":
            raw = match.group("string")
            tokens.append(_Token("string", _unescape(raw[1:-1])))
        elif match.lastgroup == "word":
            tokens.append(_Token("word", match.group("word")))
        if position >= length:
            break
    return tokens


def _unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def _parse_bool(token: _Token) -> bool:
    lowered = token.value.lower()
    if lowered in ("true", "yes"):
        return True
    if lowered in ("false", "no"):
        return False
    raise BadRequestError("Expected a boolean value (true/false).")


def _relative_time(value: str) -> datetime | None:
    match = re.fullmatch(r"(\d{1,6})([smhdw])", value.strip().lower())
    if not match:
        return None
    amount = int(match.group(1))
    unit = match.group(2)
    seconds = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
    return datetime.now(timezone.utc) - timedelta(seconds=amount * seconds)


def _parse_time(value: str) -> datetime:
    relative = _relative_time(value)
    if relative is not None:
        return relative
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise BadRequestError(
            "Invalid time value; use a relative age (24h, 7d) or ISO-8601 timestamp."
        ) from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _resolve_field(name: str) -> tuple[Any, str]:
    """Return (SQL expression / column, kind) for a whitelisted field."""
    if name in _DIRECT_FIELDS:
        kind = "time" if name == "occurred_at" else "scalar"
        return _DIRECT_FIELDS[name], kind
    if name.startswith("payload."):
        parts = name[len("payload."):].split(".")
        if not parts or len(parts) > 4 or any(not _PAYLOAD_KEY_RE.match(p) for p in parts):
            raise BadRequestError(
                "Invalid payload field name.",
                details={"field": name[:80]},
            )
        expr = Event.payload
        for part in parts:
            expr = expr[part]
        return expr, "payload"
    raise BadRequestError(
        "Unknown query field.",
        details={"field": name[:80], "allowed": sorted(_DIRECT_FIELDS) + ["payload.<key>"]},
    )


def _payload_expr(expr: Any, value: Any, operator: str) -> Any:
    if operator in (">", ">=", "<", "<="):
        if isinstance(value, bool):
            return expr.as_boolean()
        if isinstance(value, int):
            return expr.as_integer()
        if isinstance(value, float):
            return expr.as_float()
    return expr.as_string()


def _build_comparison(field: str, operator: str, tokens: list[_Token], index: int) -> tuple[Any, int]:
    expr, kind = _resolve_field(field)
    op = operator
    if op == ":":
        op = "="
    if op not in ("=", "!=", ">", ">=", "<", "<=", "contains", "startswith", "endswith", "in", "exists"):
        raise BadRequestError("Unsupported query operator.", details={"operator": op[:32]})
    if index >= len(tokens):
        raise BadRequestError("Query ended where a value was expected.", details={"field": field})
    token = tokens[index]
    index += 1

    if op == "exists":
        if token.kind != "word":
            raise BadRequestError("The 'exists' operator expects true or false.")
        exists_expr = expr.is_not(None) if kind != "payload" else expr.as_string().is_not(None)
        return (exists_expr if _parse_bool(token) else not_(exists_expr)), index

    if op == "in":
        items: list[Any] = []
        if token.kind != "op" or token.value != "(":
            if token.kind == "word" and token.value.startswith("[") and token.value.endswith("]"):
                if token.value == "[]":
                    raise BadRequestError("The 'in' operator requires at least one value.")
                items = [_parse_scalar(t["value"]) for t in _tokenize(token.value[1:-1].replace(",", " , ")) if t.kind in ("string", "word")]
            else:
                raise BadRequestError("The 'in' operator expects a list: in (a, b, c).")
        else:
            while index < len(tokens):
                item = tokens[index]
                if item.kind == "op" and item.value == ")":
                    index += 1
                    break
                if item.kind == "op" and item.value == ",":
                    index += 1
                    continue
                if item.kind not in ("string", "word"):
                    raise BadRequestError("Invalid value inside 'in' list.")
                items.append(_parse_scalar(item.value))
                index += 1
            else:
                raise BadRequestError("Unterminated 'in' list.")
        if not items or len(items) > 100:
            raise BadRequestError("'in' list must contain 1-100 values.")
        return expr.in_(items), index

    if token.kind == "op":
        raise BadRequestError("Expected a value after operator.", details={"field": field, "operator": op})
    raw_value = token.value
    if kind == "time":
        parsed_time = _parse_time(raw_value)
        value: Any = parsed_time
        if op == "contains" or op in ("startswith", "endswith"):
            raise BadRequestError("Text operators are not valid for occurred_at.")
    elif op in ("contains", "startswith", "endswith"):
        value = raw_value
        text_expr = expr.as_string() if kind == "payload" else cast(expr, __import__("sqlalchemy").String)
        escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        if op == "contains":
            return text_expr.like(f"%{escaped}%", escape="\\"), index
        if op == "startswith":
            return text_expr.like(f"{escaped}%", escape="\\"), index
        return text_expr.like(f"%{escaped}", escape="\\"), index
    else:
        value = _parse_scalar(raw_value)
        if kind == "time" and not isinstance(value, datetime):
            raise BadRequestError("occurred_at requires a time value.")
    if kind == "payload":
        left = _payload_expr(expr, value, op)
    else:
        left = expr
    if kind == "payload" and not isinstance(value, (int, float, bool)):
        value = str(value)
    if op == "=":
        return left == value, index
    if op == "!=":
        return left != value, index
    if op == ">":
        return left > value, index
    if op == ">=":
        return left >= value, index
    if op == "<":
        return left < value, index
    return left <= value, index


def _parse_scalar(raw: str) -> Any:
    lowered = raw.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered == "null":
        return None
    try:
        if re.fullmatch(r"-?\d+", raw):
            return int(raw)
        if re.fullmatch(r"-?\d+\.\d+", raw):
            return float(raw)
    except ValueError:  # pragma: no cover
        pass
    return raw


class _Parser:
    def __init__(self, tokens: list[_Token]) -> None:
        self.tokens = tokens
        self.index = 0
        self.terms = 0

    def _peek(self) -> _Token | None:
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def _take(self) -> _Token:
        token = self._peek()
        if token is None:
            raise BadRequestError("Unexpected end of query.")
        self.index += 1
        return token

    def parse_filter(self) -> Any | None:
        if self._peek() is None or (self._peek().kind == "op" and self._peek().value == "|"):
            return None
        condition = self._parse_or()
        token = self._peek()
        if token is not None and not (token.kind == "op" and token.value == "|"):
            raise BadRequestError(
                "Unexpected token in filter.",
                details={"token": token.value[:40]},
            )
        return condition

    def _parse_or(self) -> Any:
        left = self._parse_and()
        while True:
            token = self._peek()
            if token is not None and token.kind == "word" and token.value.lower() == "or":
                self.index += 1
                right = self._parse_and()
                left = or_(left, right)
            else:
                return left

    def _parse_and(self) -> Any:
        left = self._parse_term()
        while True:
            token = self._peek()
            if token is None:
                return left
            if token.kind == "word" and token.value.lower() == "and":
                self.index += 1
                right = self._parse_term()
                left = and_(left, right)
            elif token.kind == "op" and token.value == "|":
                return left
            elif token.kind == "op" and token.value == ")":
                return left
            elif token.kind == "word" and token.value.lower().split(":", 1)[0] in (
                "since",
                "after",
                "before",
                "until",
            ):
                left = and_(left, self._parse_term())
            elif token.kind == "word" or (token.kind == "op" and token.value == "("):
                left = and_(left, self._parse_term())
            else:
                return left

    def _parse_term(self) -> Any:
        self.terms += 1
        if self.terms > MAX_TERMS:
            raise BadRequestError(f"Query is limited to {MAX_TERMS} filter terms.")
        token = self._take()
        if token.kind == "op" and token.value == "(":
            inner = self._parse_or()
            closing = self._take()
            if closing.kind != "op" or closing.value != ")":
                raise BadRequestError("Unbalanced parentheses in query.")
            return inner
        if token.kind != "word":
            raise BadRequestError("Expected a field name.", details={"token": token.value[:40]})
        lowered = token.value.lower().split(":", 1)[0]
        if lowered in ("since", "after", "before", "until"):
            # since:24h / after:2026-01-01T00:00:00Z
            raw = token.value
            if ":" not in raw:
                raw = f"{raw}:{self._take().value}"
            _, _, value = raw.partition(":")
            parsed = _parse_time(value)
            if lowered in ("since", "after"):
                return Event.occurred_at >= parsed
            return Event.occurred_at <= parsed
        if ":" in token.value and token.value.count(":") >= 2:
            # bare ISO timestamp — treat as happened-at equality not supported; reject
            raise BadRequestError("Bare timestamps are not supported; use after:/before:.")
        if token.value.lower() in ("and", "or", "not"):
            raise BadRequestError("Unexpected logical operator.", details={"token": token.value})
        field = token.value
        operator_token = self._take()
        if operator_token.kind == "op":
            operator = operator_token.value
        elif operator_token.kind == "word":
            operator = operator_token.value.lower()
        else:
            raise BadRequestError("Expected an operator after the field name.")
        if operator == "exists":
            next_token = self._peek()
            if next_token is None or next_token.kind != "word":
                raise BadRequestError("The 'exists' operator expects true or false.")
            self.index += 1
            expr, kind = _resolve_field(field)
            exists_expr = expr.is_not(None) if kind != "payload" else expr.as_string().is_not(None)
            return exists_expr if _parse_bool(next_token) else not_(exists_expr)
        condition, new_index = _build_comparison(field, operator, self.tokens, self.index)
        self.index = new_index
        return condition


def _split_pipes(tokens: list[_Token]) -> list[list[_Token]]:
    segments: list[list[_Token]] = [[]]
    for token in tokens:
        if token.kind == "op" and token.value == "|":
            segments.append([])
        else:
            segments[-1].append(token)
    return segments


def _parse_sort(segment: list[_Token]) -> tuple[str, bool]:
    if not segment:
        raise BadRequestError("sort requires a field.")
    first = segment[0]
    descending = False
    name = first.value
    if name.startswith("-"):
        descending = True
        name = name[1:]
    elif name.startswith("+"):
        name = name[1:]
    elif len(segment) >= 2 and segment[1].value.lower() in _SORT_DIRS:
        descending = segment[1].value.lower() == "desc"
    elif len(segment) >= 2 and segment[1].value.lower() == "asc":
        descending = False
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]{0,63}", name):
        raise BadRequestError("Invalid sort field.")
    return name, descending


def _parse_stats(segment: list[_Token]) -> dict[str, Any]:
    # stats <agg> [as alias] (, <agg> [as alias])* [by <field> (, <field>)*]
    if not segment:
        raise BadRequestError("stats requires at least one aggregate.")
    text = " ".join(t.value for t in segment)
    by_index = None
    for i, tok in enumerate(segment):
        if tok.kind == "word" and tok.value.lower() == "by":
            by_index = i
            break
    agg_tokens = segment[:by_index] if by_index is not None else segment
    group_tokens = segment[by_index + 1:] if by_index is not None else []
    aggs: list[tuple[str, str, str]] = []  # (func, field, alias)
    i = 0
    while i < len(agg_tokens):
        tok = agg_tokens[i]
        if tok.kind == "op" and tok.value == ",":
            i += 1
            continue
        if tok.kind != "word":
            raise BadRequestError("Invalid aggregate expression.")
        name = tok.value.lower()
        alias = ""
        field_name = "*"
        if i + 1 < len(agg_tokens) and agg_tokens[i + 1].kind == "op" and agg_tokens[i + 1].value == "(":
            i += 2
            if i >= len(agg_tokens) or agg_tokens[i].kind not in ("word",):
                raise BadRequestError("Aggregate function requires a field.")
            field_name = agg_tokens[i].value
            i += 1
            if i >= len(agg_tokens) or agg_tokens[i].value != ")":
                raise BadRequestError("Unterminated aggregate function call.")
            i += 1
        else:
            i += 1
        if name not in _AGG_FUNCS:
            raise BadRequestError(
                "Unsupported aggregate function.", details={"allowed": sorted(_AGG_FUNCS)}
            )
        if name == "count" and field_name == "*":
            pass
        elif name == "count":
            _resolve_field(field_name)
        else:
            _resolve_numeric(field_name)
        if i + 1 < len(agg_tokens) and agg_tokens[i].kind == "word" and agg_tokens[i].value.lower() == "as":
            if i + 2 >= len(agg_tokens) or agg_tokens[i + 2].kind != "word":
                raise BadRequestError("Expected alias after 'as'.")
            alias = agg_tokens[i + 2].value
            if not _FIELD_NAME_RE.match(alias):
                raise BadRequestError("Invalid aggregate alias.")
            i += 3
        else:
            if i < len(agg_tokens) and not (agg_tokens[i].kind == "op" and agg_tokens[i].value == ","):
                raise BadRequestError("Unexpected token in aggregate expression.")
        if not alias:
            alias = f"{name}_{field_name.replace('.', '_')}" if field_name != "*" else "count"
        if any(a[2] == alias for a in aggs):
            raise BadRequestError("Duplicate aggregate alias.", details={"alias": alias})
        aggs.append((name, field_name, alias))
        if len(aggs) > MAX_AGG_FIELDS:
            raise BadRequestError(f"At most {MAX_AGG_FIELDS} aggregates per query.")
    groups: list[str] = []
    i = 0
    while i < len(group_tokens):
        tok = group_tokens[i]
        if tok.kind == "op" and tok.value == ",":
            i += 1
            continue
        if tok.kind != "word":
            raise BadRequestError("Invalid group-by field.")
        _resolve_field(tok.value)
        groups.append(tok.value)
        i += 1
    if len(groups) > MAX_AGG_FIELDS:
        raise BadRequestError(f"At most {MAX_AGG_FIELDS} group-by fields.")
    return {"aggs": aggs, "group_by": groups}


def _resolve_numeric(field: str) -> Any:
    expr, kind = _resolve_field(field)
    if field in ("occurred_at",):
        raise BadRequestError("Numeric aggregates cannot target occurred_at.")
    if kind == "payload":
        return expr.as_float()
    if field in ("event_type", "source", "category", "event_id", "endpoint_id", "hostname", "os_name", "agent_version"):
        raise BadRequestError("Numeric aggregates require a numeric field (payload.<key>).")
    return expr


def compile_query(text: str) -> dict[str, Any]:
    """Parse and validate a query, returning its compiled plan (no DB access)."""
    if not isinstance(text, str) or not text.strip():
        raise BadRequestError("Query must not be empty.")
    if len(text) > MAX_QUERY_CHARS:
        raise BadRequestError(f"Query exceeds {MAX_QUERY_CHARS} characters.")
    if _FORBIDDEN_RE.search(text):
        raise BadRequestError("Query contains a forbidden character sequence.")
    tokens = _tokenize(text.strip())
    if not tokens:
        raise BadRequestError("Query must not be empty.")
    segments = _split_pipes(tokens)
    parser = _Parser(segments[0])
    condition = parser.parse_filter()
    stats: dict[str, Any] | None = None
    sort: tuple[str, bool] | None = None
    limit: int | None = None
    projection: list[str] | None = None
    for segment in segments[1:]:
        if not segment:
            raise BadRequestError("Empty pipeline stage.")
        head = segment[0]
        if head.kind != "word":
            raise BadRequestError("Pipeline stage must start with a command.")
        command = head.value.lower()
        if command == "stats":
            if stats is not None:
                raise BadRequestError("Only one stats stage is allowed.")
            stats = _parse_stats(segment[1:])
        elif command == "sort":
            if sort is not None:
                raise BadRequestError("Only one sort stage is allowed.")
            sort = _parse_sort(segment[1:])
        elif command == "limit":
            if limit is not None:
                raise BadRequestError("Only one limit stage is allowed.")
            if len(segment) != 2 or segment[1].kind != "word" or not segment[1].value.isdigit():
                raise BadRequestError("limit expects a positive integer.")
            limit = max(1, min(MAX_LIMIT, int(segment[1].value)))
        elif command == "fields":
            projection = []
            for tok in segment[1:]:
                if tok.kind == "word":
                    _resolve_field(tok.value)
                    projection.append(tok.value)
            if not projection or len(projection) > 15:
                raise BadRequestError("fields expects 1-15 field names.")
        else:
            raise BadRequestError("Unknown pipeline command.", details={"command": command[:32]})
    return {
        "condition": condition,
        "stats": stats,
        "sort": sort,
        "limit": limit,
        "fields": projection,
        "text": text.strip(),
    }


def _serialize_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return as_utc(value).isoformat()
    if hasattr(value, "hex") and isinstance(getattr(value, "hex", None), str):
        try:
            return str(value)
        except Exception:  # pragma: no cover
            return value
    return value


def execute_query(
    db: Session, text: str, *, tenant_id: str = "default", default_limit: int = DEFAULT_LIMIT
) -> dict[str, Any]:
    started = time.perf_counter()
    plan = compile_query(text)
    limit = min(MAX_LIMIT, plan["limit"] or default_limit)
    condition = plan["condition"]
    base = select(Event, Endpoint.hostname).join(Endpoint, Endpoint.id == Event.endpoint_id).where(
        Event.tenant_id == tenant_id
    )
    if condition is not None:
        base = base.where(condition)

    if plan["stats"] is not None:
        stats = plan["stats"]
        columns: list[Any] = []
        names: list[str] = []
        for group_field in stats["group_by"]:
            expr, kind = _resolve_field(group_field)
            if kind == "payload":
                expr = expr.as_string()
            columns.append(expr.label(group_field.replace(".", "_")))
            names.append(group_field)
        group_exprs = list(columns)
        for agg_func, field_name, alias in stats["aggs"]:
            if agg_func == "count":
                agg_expr = func.count()
            else:
                numeric = _resolve_numeric(field_name)
                agg_expr = {"sum": func.sum, "avg": func.avg, "min": func.min, "max": func.max}[agg_func](numeric)
            columns.append(agg_expr.label(alias))
            names.append(alias)
        grouped = base.with_only_columns(*columns)
        if group_exprs:
            grouped = grouped.group_by(*group_exprs)
        sort = plan["sort"]
        if sort is not None:
            sort_name, descending = sort
            if sort_name not in names:
                raise BadRequestError("sort field must be a selected aggregate or group field.", details={"allowed": names})
            sort_expr = columns[names.index(sort_name)]
            grouped = grouped.order_by(sort_expr.desc() if descending else sort_expr.asc())
        elif stats["aggs"]:
            first_alias = stats["aggs"][0][2]
            grouped = grouped.order_by(columns[names.index(first_alias)].desc())
        rows_raw = db.execute(grouped.limit(limit)).all()
        rows = [
            {names[i]: _serialize_value(value) for i, value in enumerate(row)}
            for row in rows_raw
        ]
        elapsed = int((time.perf_counter() - started) * 1000)
        return {
            "query": plan["text"],
            "columns": names,
            "rows": rows,
            "row_count": len(rows),
            "took_ms": elapsed,
            "aggregated": True,
        }

    order_col = Event.occurred_at.desc()
    sort = plan["sort"]
    if sort is not None:
        sort_name, descending = sort
        if sort_name not in _DIRECT_FIELDS and not sort_name.startswith("payload."):
            raise BadRequestError("Invalid sort field.")
        sort_expr, kind = _resolve_field(sort_name)
        if kind == "payload":
            sort_expr = sort_expr.as_string()
        order_col = sort_expr.desc() if descending else sort_expr.asc()
    rows_raw = db.execute(base.order_by(order_col).limit(limit)).all()
    fields = plan["fields"]
    projected: list[dict[str, Any]] = []
    columns_out: list[str] = []
    for event, hostname in rows_raw:
        record = {
            "id": str(event.id),
            "event_id": event.event_id,
            "endpoint_id": str(event.endpoint_id),
            "hostname": hostname,
            "source": event.source,
            "category": event.category,
            "event_type": event.event_type,
            "occurred_at": as_utc(event.occurred_at).isoformat(),
            "payload": event.payload or {},
        }
        if fields:
            filtered: dict[str, Any] = {}
            for field in fields:
                if field == "payload" or field.startswith("payload."):
                    key = field.replace("payload.", "", 1)
                    parts = key.split(".")
                    value: Any = event.payload or {}
                    for part in parts:
                        value = value.get(part) if isinstance(value, dict) else None
                    filtered[field] = value
                else:
                    filtered[field] = record.get(field)
            projected.append(filtered)
        else:
            projected.append(record)
    if fields:
        columns_out = fields
    else:
        columns_out = ["event_id", "hostname", "source", "category", "event_type", "occurred_at", "payload"]
    elapsed = int((time.perf_counter() - started) * 1000)
    return {
        "query": plan["text"],
        "columns": columns_out,
        "rows": projected,
        "row_count": len(projected),
        "took_ms": elapsed,
        "aggregated": False,
    }


def describe_query() -> dict[str, Any]:
    return {
        "fields": sorted(_DIRECT_FIELDS) + ["payload.<key>"],
        "operators": ["=", "!=", ">", ">=", "<", "<=", "contains", "startswith", "endswith", "in", "exists"],
        "pipeline": ["stats <agg> [as alias] by <field>", "sort [-]field", "limit <n>", "fields <f1> <f2>"],
        "time": ["since:24h", "after:2026-01-01T00:00:00Z", "before:2026-01-02T00:00:00Z"],
        "aggregates": sorted(_AGG_FUNCS),
        "example": 'category = process AND payload.name contains "powershell" since:24h',
    }
