"""What the graph checker derives, what it refuses, and that unlocked files cannot change it."""

from __future__ import annotations

import copy
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from formal.engine import graph
from formal.model import grounding

REPO = Path(graph.__file__).resolve().parents[2]
NODES: dict[str, Any] = {
    "runs_land": {"kind": "assumption", "says": "Every run lands."},
    "loss": {
        "kind": "rule",
        "says": "Loss.",
        "formula": "implies(runs_land, lost <= period + run)",
    },
    "A.period": {"kind": "promise", "module": "MOD-A", "says": "22 h.", "formula": "period <= 22"},
    "A.run": {"kind": "promise", "module": "MOD-A", "says": "2 h.", "formula": "run <= 2"},
    "R-900.loss": {"kind": "claim", "of": "R-900", "says": "24 h.", "formula": "lost <= 24"},
}
LAWS = [{"id": "R-900", "title": "Loss", "status": "Confirmed", "ratchet_at": "V-1"}]
STEPS = [
    {"id": "V-1", "title": "First", "delivers_modules": ["MOD-A"]},
    {"id": "V-2", "title": "Second", "exec_after": ["V-1"], "delivers_modules": ["MOD-B"]},
]


def tree(
    root: Path,
    nodes: dict[str, Any] = NODES,
    *,
    proposed: dict[str, Any] | None = None,
    design: dict[str, Any] | None = None,
    newer: dict[str, Any] | None = None,
    complete: tuple[str, ...] = ("R-900",),
    proposed_complete: tuple[str, ...] = (),
) -> Path:
    units = design or {"MOD-A": {"period": 22, "run": 2}}
    approved = {"nodes": nodes, "complete": list(complete), "unstated": {"R-900": ["a note"]}}
    waiting = {"nodes": proposed or {}, "complete": list(proposed_complete)}
    files = {
        "formal/intent/kinds.yaml": (REPO / "formal/intent/kinds.yaml").read_text("utf-8"),
        "formal/intent/blueprint/R-900.yaml": yaml.safe_dump(approved),
        "formal/intent/confirmed.yaml": yaml.safe_dump({"laws": LAWS}),
        "formal/intent/milestones.yaml": yaml.safe_dump({"gates": STEPS}),
        "formal/model/proposed/R-900.yaml": yaml.safe_dump(waiting),
        "formal/model/design.yaml": yaml.safe_dump({"units": units}),
        "formal/model/values/R-900.yaml": yaml.safe_dump({"units": newer or {}}),
    }
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    return root


def changed(**fields: Any) -> dict[str, Any]:
    """The approved nodes with `node__field=value` replaced, or `node=None` removed."""
    nodes = copy.deepcopy(NODES)
    for key, value in fields.items():
        node, _, name = key.replace("_dot_", ".").partition("__")
        if value is None:
            del nodes[node]
        else:
            nodes.setdefault(node, {})[name] = value
    return nodes


def rows(root: Path, **kwargs: Any) -> dict[str, dict[str, Any]]:
    return {row["id"]: row for row in graph.judge(tree(root, **kwargs))["nodes"]}


def test_every_kind_derives_from_the_kinds_below_it(tmp_path: Path) -> None:
    got = rows(tmp_path)
    assert got["R-900.loss"]["uses"] == ["A.period", "A.run", "loss", "runs_land"]
    assert got["A.run"]["uses"] == ["run"]
    assert [got[i]["state"] for i in ("run", "A.run", "R-900.loss", "R-900", "V-1")] == [
        "given", "derived", "derived", "derived", "derived",
    ]  # fmt: skip
    assert graph.main([], root=tmp_path) == 0


def test_a_gap_shows_what_is_allowed_and_fails_unless_it_is_known(tmp_path: Path) -> None:
    nodes = changed(A_dot_period__formula="period <= 24")
    got = rows(tmp_path, nodes=nodes, design={"MOD-A": {"period": 24, "run": 2}})
    assert got["R-900.loss"]["why"] == "what it stands on allows lost = 26"
    assert got["R-900.loss"]["uses"] == ["A.period", "A.run", "loss", "runs_land"]
    assert (got["R-900"]["state"], got["V-1"]["state"]) == ("open", "open")
    assert graph.main([], root=tmp_path) == 1
    nodes["R-900.loss"]["not_yet"] = "the owner has not chosen 22 or 26 hours"
    assert (
        graph.main([], root=tree(tmp_path, nodes, design={"MOD-A": {"period": 24, "run": 2}})) == 0
    )


def test_a_design_that_breaks_a_promise_blocks_what_stands_on_it(tmp_path: Path) -> None:
    got = rows(tmp_path, design={"MOD-A": {"period": 22, "run": 3}})
    assert got["A.run"]["why"] == "what it stands on allows run = 3"
    assert got["A.run"]["uses"] == ["run"]
    assert got["R-900.loss"]["why"] == "follows, but stands on A.run (gap)"
    assert graph.main([], root=tmp_path) == 1


@pytest.mark.parametrize(
    "design",
    [
        {"period": 22, "run": float("nan"), "nan": 2},
        {"period": 22, "run": float("inf")},
        {"period": 22, "run <= 2 and ok": True},
        {"period": 22, "run": "2"},
    ],
)
def test_a_design_value_is_a_plain_name_with_a_number_or_yes_or_no(
    tmp_path: Path, design: dict[str, Any]
) -> None:
    assert graph.main([], root=tree(tmp_path, design={"MOD-A": design})) == 1


@pytest.mark.parametrize("approved", [True, False])
def test_a_line_cannot_state_a_design_value(tmp_path: Path, approved: bool) -> None:
    fake = {"fake": {"kind": "value", "says": "Within 2 h.", "formula": "run <= 2"}}
    nodes, proposed = ({**NODES, **fake}, None) if approved else (NODES, fake)
    root = tree(tmp_path, nodes, proposed=proposed, design={"MOD-A": {"period": 22}})
    assert graph.main([], root=root) == 1


def test_a_value_is_no_premise_for_a_claim(tmp_path: Path) -> None:
    got = rows(tmp_path, nodes=changed(loss=None), design={"MOD-A": {"period": 1, "lost": 0}})
    assert got["R-900.loss"]["state"] == "gap"


def test_approved_lines_that_fight_are_named_and_fail(tmp_path: Path) -> None:
    extra = {"kind": "promise", "module": "MOD-A", "says": "Monthly.", "formula": "period >= 720"}
    got = rows(tmp_path, nodes={**NODES, "A.monthly": extra})
    assert got["R-900.loss"]["why"] == "these cannot all be true: A.monthly, A.period"
    assert graph.main([], root=tmp_path) == 1


def test_approved_lines_that_fight_fail_even_when_nothing_stands_on_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = {"kind": "promise", "module": "MOD-A", "says": "Monthly.", "formula": "period >= 720"}
    nodes = {k: v for k, v in NODES.items() if k != "R-900.loss"} | {"A.monthly": extra}
    assert graph.main([], root=tree(tmp_path, nodes)) == 1
    assert "these cannot all be true: A.monthly, A.period" in capsys.readouterr().out


def test_a_claim_that_approved_lines_rule_out_is_a_conflict_not_a_known_gap(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    floor = {"kind": "rule", "says": "A day at least.", "formula": "lost >= 30"}
    known = {**NODES["R-900.loss"], "not_yet": "known"}
    assert graph.main([], root=tree(tmp_path, {**NODES, "floor": floor, "R-900.loss": known})) == 1
    assert "these cannot all be true: R-900.loss, floor" in capsys.readouterr().out


def test_a_module_delivered_later_does_not_count_yet(tmp_path: Path) -> None:
    got = rows(tmp_path, nodes=changed(A_dot_run__module="MOD-B"))
    assert got["R-900.loss"]["state"] == "gap"
    assert got["R-900.loss"]["why"].endswith("a module delivered after V-1 would close it")


def test_no_verdict_stands_on_a_proposal(tmp_path: Path) -> None:
    got = rows(tmp_path, nodes=changed(loss=None), proposed={"loss": NODES["loss"]})
    assert got["R-900.loss"]["state"] == "gap"
    assert got["R-900.loss"]["if_approved"]["state"] == "derived"
    assert (got["loss"]["state"], got["loss"]["if_approved"]["state"]) == ("proposed", "given")


def test_a_proposal_cannot_break_or_replace_what_is_approved(tmp_path: Path) -> None:
    bad = {"kind": "promise", "module": "MOD-A", "says": "Monthly.", "formula": "period >= 720"}
    got = rows(tmp_path, proposed={"A.monthly": bad})
    assert got["R-900.loss"]["state"] == "derived"
    assert got["R-900.loss"]["if_approved"]["state"] == "conflict"
    assert graph.main([], root=tmp_path) == 0


def test_a_requirement_is_whole_only_when_the_owner_said_so(tmp_path: Path) -> None:
    got = rows(tmp_path, complete=(), proposed_complete=("R-900",))
    assert got["R-900"]["why"] == "1 of 1 parts derived; not approved as stated in full"
    assert got["R-900"]["if_approved"]["state"] == "derived"
    assert got["R-900"]["notes"] == ["a note"]


def test_a_promise_about_a_value_nobody_chose_says_so(tmp_path: Path) -> None:
    got = rows(tmp_path, design={"MOD-A": {"period": 22}}, newer={"MOD-A": {"spare": 1}})
    assert got["A.run"]["why"] == "nothing it stands on speaks of run"
    assert got["spare"]["state"] == "given"
    assert graph.main([], root=tmp_path) == 1


def test_writing_succeeds_whatever_the_verdicts_and_checking_does_not(tmp_path: Path) -> None:
    root = tree(tmp_path, design={"MOD-A": {"period": 22, "run": 3}})
    assert graph.main(["--write"], root=root) == 0
    assert graph.main(["--check"], root=root) == 1


def test_a_line_that_nothing_stands_on_is_marked(tmp_path: Path) -> None:
    spare = {"kind": "assumption", "says": "Spare."}
    got = rows(tmp_path, nodes={**NODES, "spare_fact": spare})
    assert got["spare_fact"]["unused"] is True and "unused" not in got["runs_land"]


def test_a_yes_or_no_value_shares_its_name_with_its_node(tmp_path: Path) -> None:
    off = {"kind": "promise", "module": "MOD-A", "says": "Off.", "formula": "not coupled"}
    design = {"MOD-A": {"period": 22, "run": 2, "coupled": False}}
    assert (
        rows(tmp_path, nodes={**NODES, "A.off": off}, design=design)["A.off"]["state"] == "derived"
    )


def test_a_known_gap_that_closed_has_to_lose_its_exemption(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Left in place, `not_yet` would let a later change break the line without failing."""
    assert graph.main([], root=tree(tmp_path, changed(A_dot_run__not_yet="was 3 hours"))) == 1
    assert "A.run: holds now: remove its not_yet" in capsys.readouterr().out


def test_only_the_checker_writes_the_board(tmp_path: Path) -> None:
    root = tree(tmp_path)
    assert graph.main(["--write"], root=root) == 0
    assert graph.main(["--check"], root=root) == 0
    index, page = root / "docs/wiki/Proof.md", root / "docs/wiki/proof/R-900.md"
    assert "- [R-900](proof/R-900.md) Loss · **derived**" in index.read_text(encoding="utf-8")
    text = page.read_text(encoding="utf-8")
    assert "| `A.run` | promise | 2 h. | `run <= 2` | **derived** |" in text
    assert "Due at `V-1`. Now: **derived**" in text and "- a note" in text
    assert "| requirement | 1 | 1 |" in graph.summary(graph.judge(root))
    for edited in (index, page):
        before = edited.read_text(encoding="utf-8")
        edited.write_text("**All 23 of 23 derived.**\n" + before, encoding="utf-8")
        assert graph.main(["--check"], root=root) == 1
        edited.write_text(before, encoding="utf-8")
    left_over = root / "docs/wiki/proof/R-901.md"
    left_over.write_text("**derived**\n", encoding="utf-8")
    assert graph.main(["--check"], root=root) == 1
    assert graph.main(["--write"], root=root) == 0 and not left_over.exists()


def two_requirements(root: Path, run: int = 2, other: int = 1, more: int = 1) -> Path:
    """R-900 as above and its neighbour R-901, which shares no name with it."""
    tree(root, design={"MOD-A": {"period": 22, "run": run, "other": other}})
    laws = [*LAWS, {**LAWS[0], "id": "R-901", "title": "Next"}]

    def promise(formula: str) -> dict[str, str]:
        return {"kind": "promise", "module": "MOD-A", "says": "1.", "formula": formula}

    claim = {"kind": "claim", "of": "R-901", "says": "1.", "formula": "other <= 1"}
    spare = {f"A.spare{i}": promise("run > 0") for i in range(more - 1)}
    nodes = {"A.other": promise("other <= 1"), "R-901.other": claim} | spare
    part = {"nodes": nodes, "complete": ["R-901"]}
    (root / "formal/intent/confirmed.yaml").write_text(yaml.safe_dump({"laws": laws}), "utf-8")
    (root / "formal/intent/blueprint/R-901.yaml").write_text(yaml.safe_dump(part), "utf-8")
    return root


def git_merge(root: Path, base: str, ours: str, theirs: str) -> str:
    files = [root / name for name in ("ours", "base", "theirs")]
    for file, text in zip(files, (ours, base, theirs), strict=True):
        file.write_text(text, encoding="utf-8")
    done = subprocess.run(
        ["git", "merge-file", "-p", *map(str, files)], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stdout
    return done.stdout


def test_changes_to_two_neighbouring_requirements_merge_into_current_pages(tmp_path: Path) -> None:
    """Each change breaks one requirement. Git's merge of the two generated boards is the board
    that the merged tree generates, so nothing has to be committed again."""

    def made(run: int, other: int) -> dict[str, str]:
        return graph.pages(graph.judge(two_requirements(tmp_path, run, other)))

    base, ours, theirs, both = made(2, 1), made(3, 1), made(2, 9), made(3, 9)
    assert base["docs/wiki/proof/R-900.md"] != ours["docs/wiki/proof/R-900.md"]
    assert base["docs/wiki/proof/R-901.md"] != theirs["docs/wiki/proof/R-901.md"]
    for name in base:
        merged = git_merge(tmp_path, base[name], ours[name], theirs[name])
        assert merged == both[name], name


def test_a_line_that_shares_no_name_changes_no_word_of_a_verdict(tmp_path: Path) -> None:
    before = graph.judge(two_requirements(tmp_path, run=3))["nodes"]
    after = graph.judge(two_requirements(tmp_path, run=3, more=4))["nodes"]
    kept = {row["id"]: row for row in after}
    assert [row for row in before if row["id"] in ("R-900.loss", "A.run", "R-901.other")] == [
        kept["A.run"],
        kept["R-900.loss"],
        kept["R-901.other"],
    ]


def test_a_line_in_a_file_that_nothing_reads_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    two_requirements(tmp_path)
    (tmp_path / "formal/intent/blueprint/R-901.yml").write_text("nodes: {}\n", "utf-8")
    assert graph.main([], root=tmp_path) == 1
    assert "holds what nothing reads: R-901.yml" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("name", "content", "why"),
    [
        ("R-900", {"nodes": {"x": {"kind": "claim", "of": "R-901", "says": "x", "formula": "a"}}},
         "x is part of R-901, and is stated in R-900.yaml"),
        ("R-900", {"unstated": {"R-901": ["a note"]}}, "R-900.yaml speaks of R-901"),
        ("R-900", {"complete": ["R-901"]}, "R-900.yaml speaks of R-901"),
        ("R-999", {"nodes": {}}, "R-999.yaml is not named for a confirmed requirement"),
    ],
)  # fmt: skip
def test_a_file_speaks_only_of_the_requirement_it_is_named_for(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str, content: Any, why: str
) -> None:
    two_requirements(tmp_path)
    (tmp_path / f"formal/intent/blueprint/{name}.yaml").write_text(yaml.safe_dump(content), "utf-8")
    assert graph.main([], root=tmp_path) == 1
    assert why in capsys.readouterr().out


def test_a_formula_takes_negative_and_decimal_numbers() -> None:
    kinds: dict[str, str] = {}
    solver = graph.z3.Solver()
    solver.add(graph.formula("a >= -1.5 and a - -1 <= 0.5", kinds))
    assert str(solver.check()) == "sat" and kinds == {"a": "number"}


def with_node(node: str, **fields: Any) -> dict[str, Any]:
    return {"nodes": {**NODES, node: {**NODES[node], **fields}}}


@pytest.mark.parametrize(
    ("broken", "why"),
    [
        (
            {"design": {"MOD-A": {"period": 22, "run": 2}, "MOD-Z": {"run": 2}}},
            "run is stated twice",
        ),
        ({"newer": {"MOD-A": {"run": 2}}}, "run is stated twice"),
        ({"design": {"MOD-A": {"period": "daily"}}}, "neither a number nor yes or no"),
        ({"proposed": {"A.run": NODES["A.run"]}}, "A.run is stated twice"),
        (with_node("A.run", module="MOD-X"), "no step delivers MOD-X"),
        (with_node("A.run", kind="wish"), "unknown kind wish"),
        (with_node("R-900.loss", of="R-901"), "R-901, which does not exist"),
        (with_node("A.run", formula="runs_land <= 2"), "both as a number and as yes or no"),
    ],
)
def test_a_file_that_cannot_be_read_as_a_graph_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], broken: dict[str, Any], why: str
) -> None:
    assert graph.main([], root=tree(tmp_path, **broken)) == 1
    assert why in capsys.readouterr().out


@pytest.mark.parametrize(
    "text",
    ["__import__('os')", "a.b <= 1", "max(a, b) <= 1", "a <= True", "a and a <= 1", "a != 1"],
)
def test_a_formula_takes_nothing_else(text: str) -> None:
    with pytest.raises(ValueError):
        graph.formula(text, {})


def test_a_repeated_key_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "plan.yaml").write_text("nodes: {}\nnodes: {a: 1}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="duplication of key"):
        graph.read(tmp_path / "plan.yaml")


def test_kinds_that_stand_on_each_other_are_an_error() -> None:
    with pytest.raises(ValueError, match="circle"):
        graph.order({"a": {"from": ["b"]}, "b": {"from": ["a"]}})


def isolated(root: Path, code: str) -> subprocess.CompletedProcess[str]:
    (root / "formal/engine").mkdir(exist_ok=True)
    shutil.copy(graph.__file__, root / "formal/engine/graph.py")
    return subprocess.run(
        [sys.executable, "-I", "-c", code],
        cwd=root,
        env={"PYTHONPATH": str(root)},
        capture_output=True,
        text=True,
        check=False,
    )


def test_code_that_needs_no_approval_cannot_change_a_verdict(tmp_path: Path) -> None:
    root = tree(tmp_path)
    for planted in ("formal/__init__.py", "formal/model/__init__.py", "z3.py", "yaml.py"):
        (root / planted).write_text("raise SystemExit('planted code ran')\n", encoding="utf-8")
    done = isolated(
        root, "import runpy; runpy.run_path('formal/engine/graph.py', run_name='__main__')"
    )
    assert done.returncode == 0 and "requirement: 1 of 1 hold" in done.stdout, done


@pytest.mark.skipif(not Path("/proc/self/maps").exists(), reason="reads the loaded libraries")
def test_no_native_library_is_loaded_from_the_tree(tmp_path: Path) -> None:
    """z3 looks in the current directory first, so a file there would run inside the checker."""
    root = tree(tmp_path)
    for library in Path(graph.z3.__file__).parent.glob("lib/libz3.*"):
        shutil.copy(library, root / library.name)
    done = isolated(
        root,
        "import runpy; runpy.run_path('formal/engine/graph.py'); "
        "print(*{line.split()[-1] for line in open('/proc/self/maps') if 'libz3' in line})",
    )
    assert done.returncode == 0 and done.stdout.strip(), done
    assert str(root) not in done.stdout, done.stdout


def test_the_committed_verdicts_board_are_current() -> None:
    # Its own process, as in CI: the example z3 gives for a gap depends on what it solved before.
    check = [sys.executable, "-I", str(REPO / "formal/engine/graph.py"), "--check"]
    done = subprocess.run(check, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_grounding_page_counts_a_value_that_a_test_follows(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/test_x.py").write_text("design_value('period')\nother('run')\n", "utf-8")
    assert grounding.followed_values(tmp_path) == {"period": "tests/test_x.py"}
    assert "code_prod_backup_period_hours" in grounding.followed_values(REPO)
    (tmp_path / "formal/pinned").mkdir(parents=True)
    (tmp_path / "formal/pinned/live_facts.json").write_text('{"facts": {}}', encoding="utf-8")
    proof = graph.judge(tree(tmp_path))
    page = grounding.pages(proof, tmp_path)["R-900"]
    assert "checks: 2 of 4." in grounding.summary(proof, tmp_path)
    assert "| `run` | value | run is 2 | **nothing yet** |" in page
    assert "| `R-900.loss` | `run`, `runs_land` |" in page
    waiting = {"B.rule": {"kind": "rule", "says": "More.", "formula": "implies(seen, more <= 1)"}}
    waiting |= {"seen": {"kind": "assumption", "says": "Someone looks."}}
    waiting |= {"R-900.more": {"kind": "claim", "of": "R-900", "says": "1", "formula": "more <= 1"}}
    proof = graph.judge(tree(tmp_path, proposed=waiting))
    later = grounding.pages(proof, tmp_path)["R-900"]
    assert "| `R-900.more` | `seen` |" in later and "`B.rule`" not in later.split("### Claims")[1]


def test_a_value_keeps_its_test_unless_the_value_goes_too(tmp_path: Path) -> None:
    def git(*args: str) -> None:
        who = ["-c", "user.name=t", "-c", "user.email=t"]
        subprocess.run(["git", *who, *args], cwd=tmp_path, check=True, capture_output=True)

    design = tmp_path / "formal/model/design.yaml"
    test = tmp_path / "tests/test_x.py"
    for path in (design, test):
        path.parent.mkdir(parents=True)
    design.write_text("units: {MOD-A: {period: 22, run: 2}}\n", "utf-8")
    test.write_text("design_value('period')\ndesign_value('run')\n", "utf-8")
    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "base")
    assert grounding.main(["--base", "HEAD"], root=tmp_path) == 0
    test.write_text("design_value('period')\n", "utf-8")
    assert grounding.lost_values(tmp_path, "HEAD") == ["run"]
    assert grounding.main(["--base", "HEAD"], root=tmp_path) == 1
    design.write_text("units: {MOD-A: {period: 22}}\n", "utf-8")
    assert grounding.main(["--base", "HEAD"], root=tmp_path) == 0
