"""Evaluate Sigma rules directly against events.

Covers the parts of the Sigma specification that the Windows rules use. A rule that needs anything
else is rejected when it is compiled, so it is counted as unsupported and never half-applied.
"""

import base64
import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any

Fields = dict[str, str]  # field name -> lower-cased value
Test = Callable[[Fields, dict[str, str]], bool]  # (lower-cased, original)


class Unsupported(ValueError):
    pass


def _longest_literal(value: str) -> str:
    """The longest run of plain text in a Sigma string: any match must contain it."""
    runs, i = [""], 0
    while i < len(value):
        char = value[i]
        if char == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            char, i = value[i + 1], i + 1
        elif char in "*?":
            runs.append("")
            i += 1
            continue
        runs[-1] += char
        i += 1
    return max(runs, key=len)


def _pattern(value: str) -> tuple[str, str]:
    """A Sigma string as (kind, needle): 'eq', 'start', 'end', 'in' or 're'."""
    parts: list[str | None] = []  # None is the * wildcard
    regex, literal, i = "", "", 0
    while i < len(value):
        char = value[i]
        if char == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            char, i = value[i + 1], i + 1
        elif char == "*":
            parts.append(literal)
            parts.append(None)
            literal, regex, i = "", regex + ".*", i + 1
            continue
        elif char == "?":
            regex, literal, i = regex + ".", literal + "\0", i + 1
            continue
        regex, literal, i = regex + re.escape(char), literal + char, i + 1
    parts.append(literal)
    texts = [p for p in parts if p]
    stars = parts.count(None)
    if "\0" not in "".join(texts) and len(texts) <= 1:
        needle = texts[0] if texts else ""
        if not stars:
            return "eq", needle
        lead, trail = parts[0] == "", parts[-1] == ""
        if lead and trail:
            return "in", needle
        if lead and stars == 1:
            return "end", needle
        if trail and stars == 1:
            return "start", needle
    return "re", regex


def _matcher(value: str, cased: bool) -> Callable[[str], bool]:
    kind, needle = _pattern(value if cased else value.lower())
    if kind == "eq":
        return lambda s: s == needle
    if kind == "in":
        return lambda s: needle in s
    if kind == "start":
        return lambda s: s.startswith(needle)
    if kind == "end":
        return lambda s: s.endswith(needle)
    compiled = re.compile(needle, re.S)
    return lambda s: compiled.fullmatch(s) is not None


def _base64_offsets(value: str) -> list[str]:
    """The three ways a string can appear inside a longer base64 blob."""
    found = []
    for shift, start in ((0, 0), (1, 2), (2, 3)):
        encoded = base64.b64encode(b" " * shift + value.encode()).decode()
        trail = (len(value) + shift) % 3
        end = len(encoded) - (0, 3, 2)[trail]
        found.append(encoded[start:end])
    return found


def _dashes(value: str) -> list[str]:
    return [re.sub(r"(^|\s)[-/]", "\\g<1>" + dash, value) for dash in ("-", "/", "–", "—", "―")]


KNOWN = {"contains", "startswith", "endswith", "all", "re", "i", "m", "s", "cidr", "base64", "base64offset",
         "windash", "exists", "cased", "gt", "gte", "lt", "lte", "fieldref"}


def _field_test(key: str, raw: Any) -> Test:
    name, *mods = key.split("|")
    if set(mods) - KNOWN:
        raise Unsupported(f"modifier {'|'.join(mods)}")
    values = raw if isinstance(raw, list) else [raw]
    every = all if "all" in mods else any
    if "exists" in mods:
        want = bool(values[0])
        return lambda low, orig: (name in low) is want
    if "fieldref" in mods:
        if set(mods) - {"fieldref"}:
            raise Unsupported("fieldref with other modifiers")
        return lambda low, orig: any(low.get(name) is not None and low.get(name) == low.get(str(v)) for v in values)
    if "re" in mods:
        flags = (re.I if "i" in mods else 0) | (re.M if "m" in mods else 0) | (re.S if "s" in mods else 0)
        compiled = [re.compile(str(v), flags) for v in values]
        return lambda low, orig: every(c.search(orig.get(name, "")) is not None for c in compiled)
    if "cidr" in mods:
        networks = [ipaddress.ip_network(str(v)) for v in values]

        def inside(low: Fields, orig: dict[str, str]) -> bool:
            try:
                address = ipaddress.ip_address(orig.get(name, ""))
            except ValueError:
                return False
            return any(address in n for n in networks)

        return inside
    for op, compare in (("gt", float.__gt__), ("gte", float.__ge__), ("lt", float.__lt__), ("lte", float.__le__)):
        if op in mods:
            limit = float(values[0])

            def number(low: Fields, orig: dict[str, str], c: Any = compare, t: float = limit) -> bool:
                try:
                    return bool(c(float(orig.get(name, "")), t))
                except ValueError:
                    return False

            return number

    cased = "cased" in mods
    groups: list[list[Callable[[str], bool]]] = []
    required: list[Needs] = []  # per value: one of these must be in the field
    absent = False  # null among the values: a missing field satisfies it, an empty one does not
    for value in values:
        if value is None:
            absent = True
            required.append(None)
            continue
        if isinstance(value, bool):
            value = str(value).lower()
        texts = [str(value)]
        if "windash" in mods:
            texts = [d for t in texts for d in _dashes(t)]
        if "base64" in mods:
            texts = [base64.b64encode(t.encode()).decode() for t in texts]
            cased = True
        if "base64offset" in mods:
            texts = [o for t in texts for o in _base64_offsets(t)]
            cased = True
        # A value ending in one backslash must not escape the wildcard added after it.
        if "contains" in mods or "startswith" in mods:
            texts = [t + "\\" if (len(t) - len(t.rstrip("\\"))) % 2 else t for t in texts]
        if "contains" in mods:
            texts = [f"*{t}*" for t in texts]
        elif "startswith" in mods:
            texts = [f"{t}*" for t in texts]
        elif "endswith" in mods:
            texts = [f"*{t}" for t in texts]
        groups.append([_matcher(t, cased) for t in texts])
        literals = [_longest_literal(t.lower()) for t in texts]
        required.append(frozenset(literals) if all(literals) else None)

    def test(low: Fields, orig: dict[str, str]) -> bool:
        source = orig if cased else low
        if not name:  # a keyword: search every value
            return every(any(m(v) for v in source.values() for m in group) for group in groups)
        value = source.get(name)
        if value is None:
            if absent:
                return True
            value = ""
        return every(any(m(value) for m in group) for group in groups) if groups else False

    return _require(test, _one_of(required) if every is all else _any_of(required))


# Most events contain none of the text a rule looks for. Each test carries a set of strings of which
# at least one must appear somewhere in an event it matches (None: no such certainty), so that a rule
# is only tried on events that contain one of them.
Needs = frozenset[str] | None


def _needs(test: Test) -> Needs:
    return getattr(test, "needs", None)


def _require(test: Test, needs: Needs) -> Test:
    test.needs = needs  # type: ignore[attr-defined]
    return test


def _one_of(options: list[Needs]) -> Needs:
    """All of these hold, so any one of their requirements will do: take the most selective."""
    known = [o for o in options if o]
    return max(known, key=lambda o: (min(map(len, o)), -len(o))) if known else None


def _any_of(options: list[Needs]) -> Needs:
    """Only one of these need hold, so the requirement is all of theirs together."""
    if not options or any(o is None for o in options):
        return None
    return frozenset().union(*(o for o in options if o is not None))


# Most rules can only ever match a few event ids. Each test carries that set (None: any id), so an
# event is only shown to rules that could match it.
Ids = frozenset[str] | None


def _ids(test: Test) -> Ids:
    return getattr(test, "ids", None)


def _limit(test: Test, ids: Ids) -> Test:
    test.ids = ids  # type: ignore[attr-defined]
    return test


def _needs_all(tests: list[Test]) -> Ids:
    known = [i for i in map(_ids, tests) if i is not None]
    return frozenset.intersection(*known) if known else None


def _needs_any(tests: list[Test]) -> Ids:
    known = [_ids(t) for t in tests]
    return None if any(i is None for i in known) else frozenset().union(*(i for i in known if i is not None))


def _search(body: Any) -> Test:
    if isinstance(body, dict):
        tests = [_field_test(k, v) for k, v in body.items()]
        for test, (key, value) in zip(tests, body.items(), strict=True):
            if key == "EventID":
                _limit(test, frozenset(str(v) for v in (value if isinstance(value, list) else [value])))
        both = _limit(lambda low, orig: all(t(low, orig) for t in tests), _needs_all(tests))
        return _require(both, _one_of([_needs(t) for t in tests]))
    if isinstance(body, list):
        if all(isinstance(item, dict) for item in body):
            options = [_search(item) for item in body]
        else:
            options = [_field_test("|contains", item) for item in body]
        either = _limit(lambda low, orig: any(o(low, orig) for o in options), _needs_any(options))
        return _require(either, _any_of([_needs(o) for o in options]))
    return _field_test("|contains", body)


def _join(left: Test, right: Test, every: bool) -> Test:
    if every:
        test = _limit(lambda low, orig: left(low, orig) and right(low, orig), _needs_all([left, right]))
        return _require(test, _one_of([_needs(left), _needs(right)]))
    test = _limit(lambda low, orig: left(low, orig) or right(low, orig), _needs_any([left, right]))
    return _require(test, _any_of([_needs(left), _needs(right)]))


def _condition(text: str, searches: dict[str, Test]) -> Test:
    tokens = re.findall(r"\(|\)|[^\s()]+", text)
    position = 0

    def peek() -> str:
        return tokens[position] if position < len(tokens) else ""

    def take() -> str:
        nonlocal position
        token = peek()
        position += 1
        return token

    def either() -> Test:
        left = both()
        while peek() == "or":
            take()
            left = _join(left, both(), every=False)
        return left

    def both() -> Test:
        left = single()
        while peek() == "and":
            take()
            left = _join(left, single(), every=True)
        return left

    def single() -> Test:
        token = take()
        if token == "not":
            inner = single()
            return lambda low, orig: not inner(low, orig)
        if token == "(":
            inner = either()
            if take() != ")":
                raise Unsupported("unbalanced condition")
            return inner
        if token in ("1", "all") and peek() == "of":
            take()
            pattern = take()
            chosen = [t for n, t in searches.items()
                      if (pattern == "them" and not n.startswith("_")) or fnmatchcase(n, pattern)]
            if not chosen:
                raise Unsupported(f"nothing matches {pattern}")
            every = all if token == "all" else any
            ids = _needs_all(chosen) if token == "all" else _needs_any(chosen)
            group = _limit(lambda low, orig: every(t(low, orig) for t in chosen), ids)
            needs = [_needs(t) for t in chosen]
            return _require(group, _one_of(needs) if token == "all" else _any_of(needs))
        if token not in searches:
            raise Unsupported(f"condition uses {token!r}")
        return searches[token]

    result = either()
    if position != len(tokens):
        raise Unsupported("condition not fully understood")
    return result


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    level: str
    description: str
    author: str
    tags: tuple[str, ...]
    logsource: tuple[str, str]  # (category, service)
    test: Test
    event_ids: Ids = None
    needs: Needs = None

    @property
    def techniques(self) -> list[str]:
        return [t[7:].upper() for t in self.tags if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]

    @property
    def tactics(self) -> list[str]:
        return [t[7:].replace("_", "-") for t in self.tags
                if t.startswith("attack.") and not re.match(r"attack\.[tgs]\d", t)]


def compile_rule(doc: dict[str, Any]) -> Rule:
    try:
        detection = dict(doc["detection"])
        condition = detection.pop("condition")
        detection.pop("timeframe", None)
        searches = {name: _search(body) for name, body in detection.items()}
        conditions = condition if isinstance(condition, list) else [condition]
        tests = [_condition(c, searches) for c in conditions]
        source = doc.get("logsource", {})
        return Rule(
            str(doc.get("id", doc["title"])), str(doc["title"]), str(doc.get("level", "medium")),
            str(doc.get("description", "")), str(doc.get("author", "")), tuple(doc.get("tags") or ()),
            (str(source.get("category", "")), str(source.get("service", ""))),
            lambda low, orig: any(t(low, orig) for t in tests),
            _needs_any(tests),
            _any_of([_needs(t) for t in tests]),
        )
    except Unsupported:
        raise
    except (KeyError, TypeError, AttributeError, re.error, ValueError) as error:
        raise Unsupported(f"cannot read rule: {error}") from error
