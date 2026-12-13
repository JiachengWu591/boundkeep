"""The codes typed into the terminal (spec revision 70, §11 "码"; threat model 4.2, 4.4, C6)."""

from __future__ import annotations

from typing import Any

import pytest

from boundkeep.web.confirm import CODE_S, Confirmation, Confirmations, NeedsYes, Refused


class Terminal:
    def __init__(self) -> None:
        self.t = 0.0
        self.lines: list[str] = []
        self.codes = Confirmations(self.lines.append, clock=lambda: self.t)
        self.done: list[Any] = []

    def ask(self, name: str = "a") -> Confirmation:
        def act(token: Any) -> dict[str, Any]:
            self.done.append((name, token))
            return {"token": f"for {name}"}

        made, seconds = self.codes.ask([f"about {name}"], act)
        assert seconds == CODE_S
        return made

    def state(self, made: Confirmation) -> str:
        status = self.codes.status(made.ident)
        assert status is not None
        return str(status["state"])


@pytest.fixture
def term() -> Terminal:
    return Terminal()


def wrong(code: str) -> str:
    return f"{(int(code) + 1) % 10**8:08d}"


def test_the_code_typed_does_the_thing_once(term: Terminal) -> None:
    made = term.ask()
    assert "about a" in term.lines
    assert made.code not in "\n".join(term.lines)  # the page shows it, the terminal does not
    assert term.state(made) == "waiting"
    term.codes.typed(f"  {made.code[:4]} {made.code[4:]}\r")
    assert term.done == [("a", None)]
    assert term.codes.status(made.ident) == {
        "state": "done",
        "detail": "",
        "result": {"token": "for a"},
    }
    again = term.codes.status(made.ident)
    assert again is not None
    assert again["result"] == {}  # the token is handed out once
    term.codes.typed(made.code)
    assert term.done == [("a", None)]


def test_codes_are_eight_digits_and_differ(term: Terminal) -> None:
    codes = {term.ask().code for _ in range(50)}
    assert len(codes) > 45
    assert all(len(c) == 8 and c.isdigit() for c in codes)


def test_three_wrong_lines_void_the_code(term: Terminal) -> None:
    made = term.ask()
    for _ in range(2):
        term.codes.typed(wrong(made.code))
        assert term.state(made) == "waiting"
    term.codes.typed("x")
    assert term.state(made) == "void"
    term.codes.typed(made.code)
    assert term.done == []


def test_empty_lines_are_not_tries(term: Terminal) -> None:
    made = term.ask()
    for _ in range(9):
        term.codes.typed("   ")
    term.codes.typed(made.code)
    assert term.done


def test_a_code_is_good_for_two_minutes(term: Terminal) -> None:
    made = term.ask()
    term.t = CODE_S + 0.1
    term.codes.typed(made.code)
    assert term.done == []
    assert term.state(made) == "void"
    later = term.ask("b")
    term.t += CODE_S - 0.1
    term.codes.typed(later.code)
    assert term.done == [("b", None)]


def test_a_new_code_voids_the_one_before(term: Terminal) -> None:
    first, second = term.ask("a"), term.ask("b")
    assert (term.state(first), term.state(second)) == ("void", "waiting")
    term.codes.typed(first.code)
    assert term.done == []
    term.codes.typed(second.code)
    assert term.done == [("b", None)]


def test_voiding_from_outside(term: Terminal) -> None:
    made = term.ask()
    term.codes.void("a browser tool was used")
    term.codes.typed(made.code)
    assert term.done == []
    status = term.codes.status(made.ident)
    assert status == {"state": "void", "detail": "a browser tool was used"}


def test_nothing_is_waiting(term: Terminal) -> None:
    term.codes.typed("12345678")
    assert term.lines == ["No code is waiting to be typed."]
    assert term.codes.status("nope") is None


@pytest.mark.parametrize(
    ("answer", "done"), [("yes", True), ("YES ", True), ("y", False), ("no", False)]
)
def test_the_second_question(term: Terminal, answer: str, done: bool) -> None:
    calls: list[Any] = []

    def act(token: Any) -> dict[str, Any]:
        calls.append(token)
        if token is None:
            raise NeedsYes(["a click may be waiting"], ["run-1"])
        return {}

    made, _ = term.codes.ask(["x"], act)
    term.codes.typed(made.code)
    status = term.codes.status(made.ident)
    assert status is not None
    assert status["needs_yes"] is True
    assert "a click may be waiting" in term.lines
    term.codes.typed(answer)
    assert calls == ([None, ["run-1"]] if done else [None])
    assert term.state(made) == ("done" if done else "void")


def test_only_one_yes_can_be_asked_for(term: Terminal) -> None:
    def act(_token: Any) -> dict[str, Any]:
        raise NeedsYes(["again"], [])

    made, _ = term.codes.ask(["x"], act)
    term.codes.typed(made.code)
    term.codes.typed("yes")
    assert term.state(made) == "void"


@pytest.mark.parametrize("error", [Refused("the console is locked"), RuntimeError("secret")])
def test_a_refused_or_broken_action_is_over(term: Terminal, error: Exception) -> None:
    def act(_token: Any) -> dict[str, Any]:
        raise error

    made, _ = term.codes.ask(["x"], act)
    term.codes.typed(made.code)
    status = term.codes.status(made.ident)
    assert status is not None
    assert status["state"] == "failed"
    assert "secret" not in status["detail"] + "".join(term.lines)
    term.codes.typed(made.code)
    assert term.lines[-1] == "No code is waiting to be typed."
