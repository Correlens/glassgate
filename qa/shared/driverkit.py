"""What every driver needs: the conversation with Convient, a place for evidence, and honest names.

Copy it to `qa/shared/driverkit.py`; the examples beside it import it from there. It needs only the
standard library.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


class Refused(Exception):
    """The action was not done, with the reason a person would want to read."""


def serve(**answers: Callable[..., dict[str, Any]]) -> None:
    """Answer one request per line until nobody asks any more, then close the product."""
    for stream in (sys.stdin, sys.stdout):
        stream.reconfigure(encoding="utf-8")
    out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)  # what a library prints is a remark, never an answer
    known, running = answers["describe"]()["actions"], False
    try:
        for line in sys.stdin:
            request = json.loads(line)
            call = request.pop("call")
            running = call != "close" and (running or call == "open")
            if call == "do" and request["action"] not in known:
                answer = {"refused": f"unknown action {request['action']}"}
            else:
                try:
                    answer = answers[call](**request)
                except Refused as reason:
                    answer = {"refused": str(reason)}
            print(json.dumps(answer, ensure_ascii=False), file=out, flush=True)
    finally:
        if running:
            answers["close"]()


_kept = 0


def evidence(suffix: str) -> pathlib.Path:
    """The next free file for what `see` keeps. Convient names the folder and cleans it up."""
    global _kept
    _kept += 1
    return pathlib.Path(os.environ["QA_EVIDENCE_DIR"]) / f"seen-{_kept}{suffix}"


# ------------------------------------------------------------------ names for the things in a tree

@dataclass(eq=False)
class Node:
    """One thing of a screen that is read as a tree. `name` is what the product itself calls it."""

    name: str = ""
    kind: str = ""
    id: str = ""
    value: str = ""
    acts: bool = False
    writes: bool = False
    focused: bool = False
    native: Any = None
    parent: Node | None = None
    children: list[Node] = field(default_factory=list)

    def add(self, child: Node) -> Node:
        child.parent = self
        self.children.append(child)
        return child

    def walk(self) -> list[Node]:
        return [self, *(node for child in self.children for node in child.walk())]


def _words(node: Node) -> list[str]:
    """What is written inside a node, without what belongs to another thing that can be acted on."""
    own = [node.name] if node.name else []
    return own + [word for child in node.children if not (child.acts or child.writes) for word in _words(child)]


def title(screen: Node) -> str:
    """What a person calls this screen: the first words that belong to no button and no field."""
    return next(iter(_words(screen)), next((node.name for node in screen.walk() if node.name), ""))


def label(node: Node) -> str:
    """What a person calls this thing: its own name, what is written on it, or the words before a
    field. Empty when there is none. An id is never a label: nobody can read it on the screen."""
    if node.name:
        return node.name
    if node.writes:
        before = node.parent.children[:node.parent.children.index(node)] if node.parent else []
        return next((words[-1] for one in reversed(before) if not (one.acts or one.writes) and (words := _words(one))), "")
    return " ".join(dict.fromkeys(_words(node)))


def _row(node: Node, same: list[Node]) -> str:
    """The first words of the row a thing is in: the largest part of the screen that holds this one
    and none of those that look the same."""
    row = node
    while row.parent and not any(one is not node and one in row.parent.walk() for one in same):
        row = row.parent
    own = set(_words(node)) | {label(node)}
    return next((word for word in _words(row) if word not in own), "")


def things(screen: Node) -> list[dict[str, Any]]:
    """Every thing that can be acted on, each with a label and a locator that finds no other thing,
    although Convient also accepts a part of one. `node` is for the driver; `targets` leaves it out."""
    found = [node for node in screen.walk() if node.acts or node.writes]
    rows = [{"label": label(node), "kind": node.kind, "node": node,
             "locator": {key: value for key, value in (("name", label(node)), ("kind", node.kind), ("id", node.id)) if value}}
            for node in found]
    for row in [*rows]:
        same = [one["node"] for one in rows if one["label"] == row["label"] and one["kind"] == row["kind"]]
        if len(same) > 1 and (words := _row(row["node"], same)):
            row["locator"]["row"] = words
    plain = [dict(row["locator"]) for row in rows]
    for number, row in enumerate(rows):
        if sum(plain[number].items() <= other.items() for other in plain) > 1:
            row["locator"]["nth"] = sum(one["kind"] == row["kind"] for one in rows[:number + 1])
        row["states"] = ["focused"] if row["node"].focused else []
        if row["node"].value:
            row["value"] = row["node"].value
    return rows


def targets(screen: Node) -> list[dict[str, Any]]:
    """The answer of `see` to what can be acted on."""
    return [{key: value for key, value in row.items() if key != "node"} for row in things(screen)]


def the_thing(screen: Node, target: dict[str, Any]) -> dict[str, Any]:
    """The one thing with exactly this locator on the present screen, or `Refused`."""
    found = [row for row in things(screen) if row["locator"] == target]
    if len(found) != 1:
        raise Refused(f"{json.dumps(target, ensure_ascii=False)} is not on the screen any more")
    return found[0]


#: How a thing of a tree is named in a locator. Any part is enough when only one thing has it.
TARGET = {"type": "object", "minProperties": 1, "properties": {
    "name": {"type": "string", "description": "What a person calls it"},
    "kind": {"type": "string"},
    "id": {"type": "string", "description": "The product's own id; it stays when the language changes"},
    "row": {"type": "string", "description": "First words of the row it is in, when several look the same"},
    "nth": {"type": "integer", "minimum": 1, "description": "Its number among all things of its kind, when nothing else tells it apart"}}}


def written(screen: Node) -> str:
    """Everything a person can read, in the order of the screen, with the values of fields."""
    lines = [line for node in screen.walk() for line in (node.name, node.value) if line]
    return "\n".join(line for number, line in enumerate(lines) if number == 0 or line != lines[number - 1])
