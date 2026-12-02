"""OBSERVE / pure DERIVE ledger (``project_layout_observation``), in memory.

A modelled read owner over an in-memory "filesystem" stands in for the real
owners; nothing touches disk. Covered: recording, the fresh OBSERVE at every
boundary, reuse only on full equality, resume of the full proof on the first
difference with each read performed once, exceptions and out-parameters as
outcomes, strict canonical equality (full stat stamps, set order), and the
strict serving mode the I/O-guard harness uses.
"""

from __future__ import annotations

import os
import unittest
from pathlib import Path

from literate_ai.adapters import project_layout_observation as ledger
from literate_ai.adapters.project_layout_observation import (
    ObservationMismatch,
    canonical,
    current_identity,
    observe_again,
    observed,
    recording,
    serving,
)


class _Fs:
    def __init__(self, files):
        self.files = dict(files)
        self.reads = []

    def read(self, path):
        self.reads.append(path)
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]


FS = _Fs({})


@observed("model.read")
def _read(path):
    return FS.read(path)


@observed("model.census")
def _census(directory, out):
    FS.reads.append("census:" + directory)
    out.clear()
    out.update({k: len(v) for k, v in FS.files.items() if k.startswith(directory)})
    return len(out)


def _derive():
    """A modelled proof: data-dependent reads, a caught negative probe, an
    out-parameter, and a typed refusal."""
    index = _read("index").decode()
    names = index.split(",") if index else []
    total = 0
    for name in names:
        try:
            total += len(_read(name))
        except FileNotFoundError:
            total -= 1
    sizes = {}
    _census("d", sizes)
    if "stop" in names:
        raise ValueError("typed refusal: stop")
    return f"identity:{total}:{sorted(sizes.items())}"


class LedgerTests(unittest.TestCase):
    def setUp(self):
        FS.files = {"index": b"a,b", "a": b"xx", "b": b"yyy", "d1": b"q"}
        FS.reads = []

    def test_recording_is_transparent_and_complete(self):
        plain = _derive()
        plain_reads = list(FS.reads)
        FS.reads = []
        with recording() as record:
            value = _derive()
        self.assertEqual(value, plain)
        self.assertEqual(FS.reads, plain_reads)
        observation = record.observation(value)
        self.assertIsNotNone(observation)
        self.assertEqual(
            [o.name for o in observation.outcomes],
            ["model.read"] * 3 + ["model.census"],
        )

    def test_equal_fresh_observe_reuses_and_reads_everything_again(self):
        holder = [None]
        first = current_identity(holder, _derive)
        FS.reads = []
        derived = []
        again = current_identity(holder, lambda: derived.append(1) or _derive())
        self.assertEqual(again, first)
        self.assertEqual(derived, [])  # DERIVE reused
        self.assertEqual(FS.reads, ["index", "a", "b", "census:d"])  # all re-read

    def test_difference_runs_the_full_proof_with_each_read_once(self):
        holder = [None]
        current_identity(holder, _derive)
        FS.files["b"] = b"changed!"
        FS.reads = []
        fresh = current_identity(holder, _derive)
        reads = list(FS.reads)
        self.assertEqual(fresh, _derive_plain())
        # The fresh OBSERVE stopped at the difference ("b"); the full proof
        # consumed those outcomes and read only the rest live: once each.
        self.assertEqual(reads, ["index", "a", "b", "census:d"])

    def test_data_dependent_branch_change_runs_the_full_proof(self):
        holder = [None]
        current_identity(holder, _derive)
        FS.files["index"] = b"a,c"  # c absent -> caught negative probe
        self.assertEqual(current_identity(holder, _derive), _derive_plain())

    def test_negative_probe_turning_positive_is_a_difference(self):
        FS.files["index"] = b"a,c"
        holder = [None]
        first = current_identity(holder, _derive)
        FS.files["c"] = b"now"  # absent -> present
        fresh = current_identity(holder, _derive)
        self.assertNotEqual(fresh, first)
        self.assertEqual(fresh, _derive_plain())

    def test_out_parameter_change_is_a_difference(self):
        holder = [None]
        first = current_identity(holder, _derive)
        FS.files["d2"] = b"new"
        self.assertNotEqual(current_identity(holder, _derive), first)

    def test_typed_error_and_precedence_are_the_full_proofs_own(self):
        holder = [None]
        current_identity(holder, _derive)
        FS.files["index"] = b"stop,a"
        with self.assertRaises(ValueError) as raised:
            current_identity(holder, _derive)
        self.assertEqual(str(raised.exception), "typed refusal: stop")

    def test_owner_raising_live_when_recorded_ok(self):
        holder = [None]
        current_identity(holder, _derive)
        del FS.files["index"]
        with self.assertRaises(FileNotFoundError):
            current_identity(holder, _derive)

    def test_strict_serving_answers_derive_without_reads(self):
        with recording() as record:
            value = _derive()
        observation = record.observation(value)
        FS.reads = []
        FS.files = {}  # the "filesystem" is gone: DERIVE must not need it
        with serving(observation.outcomes, live=False):
            self.assertEqual(_derive(), value)
        self.assertEqual(FS.reads, [])

    def test_strict_serving_refuses_an_unobserved_owner_call(self):
        with recording() as record:
            _read("index")
        observation = record.observation(None)
        with serving(observation.outcomes, live=False):
            _read("index")
            with self.assertRaises(ObservationMismatch):
                _read("a")

    def test_unencodable_outcome_disables_reuse(self):
        @observed("model.opaque")
        def opaque():
            return object()

        with recording() as record:
            opaque()
        self.assertIsNone(record.observation(None))
        holder = [None]
        calls = []
        current_identity(holder, lambda: calls.append(1) or opaque() and "v")
        current_identity(holder, lambda: calls.append(1) or opaque() and "v")
        self.assertEqual(calls, [1, 1])  # always the full proof

    def test_nested_record_invisible_to_outer_marks_outer_incomplete(self):
        with recording() as outer:
            with recording():
                _read("a")
        self.assertIsNone(outer.observation(None))

    def test_nested_owner_calls_are_inside_the_outer_owner(self):
        @observed("model.outer")
        def outer_owner():
            return _read("a") + _read("b")

        with recording() as record:
            outer_owner()
        names = [o.name for o in record.observation(None).outcomes]
        self.assertEqual(names, ["model.outer"])

    def test_observation_is_never_persisted(self):
        import pickle

        with recording() as record:
            _read("a")
        with self.assertRaises(TypeError):
            pickle.dumps(record.observation(None))

    def test_canonical_is_strict(self):
        a = os.stat_result((0o100644, 1, 2, 1, 0, 0, 5, 10, 10, 10))
        b = os.stat_result((0o100644, 1, 2, 1, 0, 0, 5, 10, 10, 10))
        self.assertEqual(canonical(a), canonical(b))
        self.assertNotEqual(canonical({"a": 1, "b": 2}), canonical({"b": 2, "a": 1}))
        self.assertNotEqual(canonical(Path("x")), canonical("x"))
        self.assertNotEqual(canonical((1,)), canonical([1]))
        self.assertNotEqual(canonical(b"1"), canonical("1"))
        with self.assertRaises(ledger.Unobservable):
            canonical(lambda: None)

    def test_fresh_observe_reports_the_differing_outcome(self):
        with recording() as record:
            _derive()
        observation = record.observation("v")
        FS.files["a"] = b"z"
        equal, fresh = observe_again(observation)
        self.assertFalse(equal)
        self.assertEqual([o.name for o in fresh], ["model.read", "model.read"])


class CodexCounterTests(unittest.TestCase):
    """Exact Codex ledger counters (exception state, aliasing, topology)."""

    def test_oserror_filename_is_observable_state(self):
        state = {"name": "A"}

        @observed("model.missing")
        def missing():
            raise FileNotFoundError(2, "missing", state["name"])

        def derive():
            try:
                missing()
            except FileNotFoundError as exc:
                return exc.filename

        self.assertNotEqual(
            canonical(FileNotFoundError(2, "missing", "A")),
            canonical(FileNotFoundError(2, "missing", "B")),
        )
        holder = [None]
        self.assertEqual(current_identity(holder, derive), "A")
        state["name"] = "B"
        self.assertEqual(current_identity(holder, derive), derive())
        self.assertEqual(derive(), "B")

    def test_oserror_slots_errno_winerror_filename2(self):
        base = OSError(2, "x", "a", None, "b")
        self.assertNotEqual(canonical(base), canonical(OSError(2, "x", "a", None, "c")))
        self.assertNotEqual(
            canonical(base), canonical(OSError(13, "x", "a", None, "b"))
        )

    def test_exception_cause_and_attributes_are_state(self):
        first, second = ValueError("v"), ValueError("v")
        first.__cause__ = KeyError("a")
        second.__cause__ = KeyError("b")
        self.assertNotEqual(canonical(first), canonical(second))
        first, second = ValueError("v"), ValueError("v")
        first.code = "x"
        second.code = "y"
        self.assertNotEqual(canonical(first), canonical(second))

    def test_unreviewed_builtin_exception_is_unobservable(self):
        with self.assertRaises(ledger.Unobservable):
            canonical(SyntaxError("x"))

    def test_mutable_dataclass_result_is_not_aliased_by_the_record(self):
        import dataclasses

        @dataclasses.dataclass
        class Box:
            data: dict

        @observed("model.box")
        def box():
            return Box({"x": 1})

        def derive():
            value = box()
            seen = value.data["x"]
            value.data["x"] = 2
            return seen

        with recording() as record:
            first = derive()
        observation = record.observation(first)
        self.assertIsNotNone(observation)
        with serving(observation.outcomes, live=False):
            self.assertEqual(derive(), first)
        with serving(observation.outcomes, live=False):
            self.assertEqual(derive(), 1)

    def test_alias_topology_is_observable(self):
        shared = {"mode": True}

        @observed("model.pair")
        def pair():
            if shared["mode"]:
                a = {}
                return (a, a)
            return ({}, {})

        def derive():
            a, b = pair()
            return a is b

        self.assertNotEqual(canonical(({},) * 2), canonical(({}, {})))
        holder = [None]
        self.assertTrue(current_identity(holder, derive))
        with recording() as record:
            derive()
        with serving(record.observation(True).outcomes, live=False):
            self.assertTrue(derive())  # the clone reproduces the sharing
        shared["mode"] = False
        self.assertFalse(current_identity(holder, derive))
        self.assertFalse(derive())

    def test_result_sharing_an_argument_node_is_unobservable(self):
        @observed("model.echo")
        def echo(value):
            return value

        with recording() as record:
            echo({"a": 1})
        self.assertIsNone(record.observation(None))

    def test_merge_successor_overlays_lineage_identity(self):
        from literate_ai.adapters.project_layout_migration import (
            merge_successor_overlays,
        )

        def row(source, node, before, after_node, after):
            return {
                "source": source,
                "node": node,
                "from": before,
                "after_node": after_node,
                "to": after,
                "mode": 0o644,
            }

        model = {"aliased": False}

        @observed("model.successors")
        def successors():
            first = row("a.json", [1], "f0", [2], "f1")
            second = row("litai/a.json", [2], "f1", [3], "f2")
            third = dict(first) if not model["aliased"] else first
            return {
                "catalog": {
                    "journal_names": ["c"],
                    "replaced": {"litai/a.json": first},
                },
                "framework": {
                    "journal_names": ["f"],
                    "replaced": {"litai/a.json": second},
                },
                "extra": {"journal_names": [], "replaced": {}, "probe": third},
            }

        def derive():
            replaced, overlay, admitted, moved = merge_successor_overlays(successors())
            return canonical((replaced, overlay, sorted(admitted), moved))

        plain = derive()
        holder = [None]
        self.assertEqual(current_identity(holder, derive), plain)
        with recording() as record:
            recorded = derive()
        with serving(record.observation(recorded).outcomes, live=False):
            self.assertEqual(derive(), plain)  # `is` lineage reproduced
        self.assertEqual(current_identity(holder, derive), plain)
        model["aliased"] = True  # equal values, different sharing
        equal, _fresh = observe_again(record.observation(recorded))
        self.assertFalse(equal)
        self.assertEqual(current_identity(holder, derive), derive())

    def test_unencodable_fresh_outcome_is_delivered_once(self):
        calls = []
        answers = {1: "ok", 2: object(), 3: "ok"}

        @observed("model.read_once")
        def read():
            calls.append(len(calls) + 1)
            return answers[calls[-1]]

        def derive():
            return type(read()).__name__

        holder = [None]
        self.assertEqual(current_identity(holder, derive), "str")
        self.assertEqual(calls, [1])
        self.assertEqual(current_identity(holder, derive), "object")
        self.assertEqual(calls, [1, 2])

    def test_unencodable_fresh_out_argument_is_the_live_state(self):
        calls = []

        @observed("model.fill")
        def fill(out):
            calls.append(1)
            out.clear()
            out["v"] = "s" if len(calls) == 1 else object()
            return None

        def derive():
            out = {}
            fill(out)
            return type(out["v"]).__name__

        holder = [None]
        self.assertEqual(current_identity(holder, derive), "str")
        self.assertEqual(current_identity(holder, derive), "object")
        self.assertEqual(len(calls), 2)

    def test_fresh_result_sharing_its_argument_restarts_the_full_proof(self):
        calls = []

        @observed("model.maybe_echo")
        def maybe_echo(value):
            calls.append(1)
            return {"x": 1} if len(calls) == 1 else value

        def derive():
            arg = {"x": 1}
            return maybe_echo(arg) is arg

        holder = [None]
        self.assertFalse(current_identity(holder, derive))
        self.assertTrue(current_identity(holder, derive))  # the full proof's own
        self.assertEqual(len(calls), 3)  # fresh read + restarted proof (stated)

    def test_cross_call_alias_positive_and_negative(self):
        model = {"shared": True}
        cache = {}

        @observed("model.a")
        def a():
            return cache

        @observed("model.b")
        def b():
            return cache if model["shared"] else {}

        def derive():
            return a() is b()

        holder = [None]
        self.assertTrue(current_identity(holder, derive))
        self.assertTrue(current_identity(holder, derive))
        with recording() as record:
            derive()
        # A node re-seen across owner calls is never claimed observable.
        self.assertIsNone(record.observation(True))
        model["shared"] = False  # equal values, broken sharing
        self.assertFalse(current_identity(holder, derive))
        self.assertFalse(derive())

    def test_cross_call_sharing_without_reseen_nodes_stays_observable(self):
        inner = {"k": 1}

        @observed("model.first")
        def first():
            return {"p": [1]}

        @observed("model.second")
        def second():
            return {"q": [2]}

        with recording() as record:
            first()
            second()
        self.assertIsNotNone(record.observation(None))
        del inner

    def test_mutation_of_an_already_returned_node_is_not_hidden(self):
        shared = {}
        model = {"x": 1}

        @observed("model.a_set")
        def a():
            shared.clear()
            shared["x"] = 1
            return shared

        @observed("model.b_set")
        def b():
            shared["x"] = model["x"]
            return shared

        def derive():
            a()
            return b()["x"]

        holder = [None]
        self.assertEqual(current_identity(holder, derive), 1)
        model["x"] = 2
        self.assertEqual(current_identity(holder, derive), 2)
        self.assertEqual(derive(), 2)

    def test_mutated_argument_reaching_an_earlier_outcome_is_unencodable(self):
        @observed("model.source")
        def source():
            return {"n": 1}

        @observed("model.bump")
        def bump(value):
            value["n"] += 1

        with recording() as record:
            bump(source())
        self.assertIsNone(record.observation(None))


class _CodedError(RuntimeError):
    """The typed-error shape of ProjectLayoutPlanError / store errors."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class _OpaqueError(RuntimeError):
    def __init__(self, code):
        super().__init__()
        self._code = code

    def __str__(self):
        return f"opaque {id(self)}"


class ExceptionCloneTests(unittest.TestCase):
    """perf3: recording an owner's typed error is transparent (it once raised
    TypeError from ``copy.copy`` re-running ``__init__(code, message)``), and
    a served error renders exactly as the live one."""

    def test_coded_error_is_transparent_observable_and_served(self):
        state = {"code": "a"}

        @observed("model.coded")
        def coded():
            raise _CodedError(state["code"], "refused")

        def derive():
            try:
                coded()
            except _CodedError as exc:
                return (exc.code, str(exc))

        with recording() as record:
            value = derive()
        self.assertEqual(value, ("a", "refused"))
        observation = record.observation(value)
        self.assertIsNotNone(observation)
        with serving(observation.outcomes, live=False):
            self.assertEqual(derive(), value)
        self.assertTrue(observe_again(observation)[0])
        state["code"] = "b"
        self.assertFalse(observe_again(observation)[0])

    def test_served_oserror_renders_as_live(self):
        @observed("model.missing")
        def missing():
            raise FileNotFoundError(2, "No such file or directory", "/x")

        def derive():
            try:
                missing()
            except FileNotFoundError as exc:
                return str(exc)

        with recording() as record:
            value = derive()
        with serving(record.observation(value).outcomes, live=False):
            self.assertEqual(derive(), value)
        self.assertNotIn("-> None", value)

    def test_unfaithful_copy_is_unobservable_but_transparent(self):
        @observed("model.opaque")
        def opaque():
            raise _OpaqueError("c")

        with recording() as record:
            with self.assertRaises(_OpaqueError):
                opaque()
        self.assertIsNone(record.observation(None))


class CensusOutArgumentTests(unittest.TestCase):
    """Codex real-input finding (journey1 S1 shape): observe_project_layout
    re-passed ONE ``parent_census`` dict as the census out-argument of the
    initial and the closing capture, so the closing capture's mutated
    argument was a node already seen -> encoded=False -> metadata reuse was
    never possible. The ledger rule stays; each capture owner call gets its
    own census buffer and the DERIVE takes it over (also on refusal)."""

    def setUp(self):
        self.tree = {"d": ("a", "b"), "refuse": False}

        @observed("model.capture")
        def capture(root, *, census):
            census["d"] = self.tree["d"]
            if self.tree["refuse"]:
                raise ValueError("capture refused after a partial census")
            return {"nodes": len(self.tree["d"])}

        self.capture = capture

    def test_shared_out_dict_is_unobservable(self):
        parent = {}

        def derive():
            for _ in range(2):  # initial and closing capture
                parent.clear()
                self.capture("r", census=parent)
            return tuple(sorted(parent.items()))

        with recording() as record:
            value = derive()
        self.assertIsNotNone(record._recorder.outcomes[0].encoded)
        self.assertIsNone(record._recorder.outcomes[1].encoded)  # encoded=False
        self.assertIsNone(record.observation(value))

    def _fresh_buffer_derive(self, parent):
        def capture():
            parent.clear()
            census = {}
            try:
                return self.capture("r", census=census)
            finally:
                parent.update(census)

        def derive():
            capture()
            capture()
            return tuple(sorted(parent.items()))

        return derive

    def test_fresh_buffer_is_observable_equal_and_detects_change(self):
        derive = self._fresh_buffer_derive({})
        holder = [None]
        first = current_identity(holder, derive)
        self.assertIsNotNone(holder[0])
        self.assertTrue(observe_again(holder[0])[0])
        self.assertEqual(current_identity(holder, derive), first)
        self.tree["d"] = ("a", "b", "c")  # a real census change
        self.assertFalse(observe_again(holder[0])[0])
        self.assertEqual(current_identity(holder, derive), derive())
        self.assertNotEqual(derive(), first)

    def test_fresh_buffer_keeps_partial_census_on_refusal(self):
        parent = {}
        derive = self._fresh_buffer_derive(parent)
        self.tree["refuse"] = True
        with recording():
            with self.assertRaises(ValueError):
                derive()
        self.assertEqual(parent, {"d": ("a", "b")})


def _derive_plain():
    return _derive()


if __name__ == "__main__":
    unittest.main()
