"""Stage 1 env-var graph, workflow side: B1 `secrets.X` references and B3 `TF_VAR_*` providers.

Workflow YAML is parsed with PyYAML. Two things in it are not YAML: GitHub expressions (so
patterns are applied to the string leaves of the parsed tree) and `run:` shell. The shell of the
two wrapper scripts is never read. A workflow `run:` block is only scanned for the wrapper
invocation and for `TF_VAR_*` exports, with a crude word split. What could run tofu in a form
the scan cannot bind to a stack is an extraction error: an unrecognised wrapper mention, a
program named by a variable or a glob, a direct `tofu` call that takes input variables, a
wrapper held in `env:` or copied to another name. A `TF_VAR_*` counts as provided only when it
is exported on every path to the call. Base dependencies only (the HCL parser is imported
lazily).
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from pathlib import Path
from typing import Any

import yaml

__all__ = [
    "UNSCOPED",
    "add_b3",
    "compute_gh_env_key_diffs",
    "extract_wf_secret_refs",
    "lex_run",
    "workflow_files",
]

UNSCOPED = "<repo_unscoped>"
_SECRET_RE = re.compile(r"\bsecrets\.([A-Z][A-Z0-9_]*)\b")
_FALLBACK_RE = re.compile(
    r"(?i:secrets)\s*(?:\.\s*|\[\s*')([A-Za-z_]\w*)(?:'\s*\])?"
    r"(?:\s*\))*\s*\|\|\s*(?:\(\s*)*(?:'\{\}'|\"\{\}\"|''|\"\"|(?i:null)\b)"
)
# Inside `${{ }}` GitHub also accepts `secrets['x']`, any letter case and computed keys.
_EXPR_RE = re.compile(r"\$\{\{((?:'[^']*'|[^'])*?)\}\}")
_ACCESS_RE = re.compile(
    r"'[^']*'|(?<![\w.-])(?P<ctx>(?i:secrets))(?![\w-])"
    r"(?:\s*\.\s*(?P<dot>[A-Za-z_]\w*)|\s*\[\s*'(?P<key>\w+)'\s*\])?"
)
_WRAPPER = "run_iac_stack.sh"
_TF_CMDS = frozenset({"plan", "plan-summary", "apply", "pr-plan"})  # run tofu: need TF_VAR_*
_NO_TF_CMDS = frozenset(  # wrapper commands that never run tofu on a stack
    {
        "fmt-check",
        "validate-all",
        "preview-train",
        "preview-teardown",
        "print-tf-encryption",
        "summarize-plan-json",
        "plan-changeset-sha256",
        "verify-destroy-targets",
        "verify-pr-changeset",
        "verify-formal-plan",
    }
)
_BENIGN_HEADS = frozenset({"cp", "chmod", "echo", "printf"})
_SAFE_TOFU = frozenset({"fmt", "init", "output", "show", "validate", "version"})  # no variables
_QUOTED_RE = re.compile(r"""\\.|"(?:\\.|[^"\\])*"|'[^']*'""")
_SEPARATOR_RE = re.compile(r"&&|\|\||;|\|")
_HEREDOC_RE = re.compile(r"""(?<!<)<<(?!<)-?\s*\\?["']?([A-Za-z_]\w*)""")
_TOFU_RE = re.compile(  # group 1: the subcommand after `tofu` and its global flags
    r"""(?:^|[\s(`/"'])(?:tofu|terraform)["']?(?:\s+-[^\s)]+)*\s+([A-Za-z$"'][^\s)<>]*)"""
)
_SCRIPT_RE = re.compile(  # the script an interpreter is given: (flags, operand)
    r"""(?:(?:^|[\s(`])(?:bash|sh|source)|^\s*\.)\s+"""
    r"""((?:-\w*o\s+\w+\s+|--?[\w-]+\s+)*)["']?([^\s"'<>)]+)"""
)
_NOEXEC_RE = re.compile(r"(?:^|\s)-[A-Za-z]*n[A-Za-z]*(?=\s)")  # `bash -n` only parses
_ESCAPE_RE = re.compile(r"\\.")
_PREFIXES = frozenset(  # words that may precede the program of a command
    "then do else elif if while until ! { ( time nohup exec command sudo env timeout nice "
    "xargs stdbuf".split()
)
_KEEPS_TF_VAR = re.compile(  # an assignment that stays in the shell, not a command prefix
    r"""\s*(?:(?:then|do|else)\s+)*(TF_VAR_\w+)\+?=(?:\S*\s*$|"?\$\()"""
)
_SPLIT = str.maketrans({c: " " for c in "\"'()`{}<>"})
_GATE = ("R-013", "V-M2-05")


def _yaml_files(wf_dir: Path) -> list[Path]:
    return sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")]) if wf_dir.is_dir() else []


def workflow_files(root: Path) -> list[Path]:
    return _yaml_files(root / ".github" / "workflows")


def _walk_strings(node: Any) -> list[str]:
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in (*_walk_strings(k), *_walk_strings(v))]
    if isinstance(node, list):
        return [s for v in node for s in _walk_strings(v)]
    return []


def _secret_refs(strings: list[str]) -> tuple[set[str], bool]:
    """Return (secret names referenced, whether an expression reads one it does not name)."""
    names = {n for text in strings for n in _SECRET_RE.findall(text)}
    unbound = False
    for expr in (e for text in strings for e in _EXPR_RE.findall(text)):
        for m in _ACCESS_RE.finditer(expr):
            if m["ctx"]:
                name = m["dot"] or m["key"]
                unbound = unbound or not name
                if name:
                    names.add(name.upper())  # GitHub secret names are case-insensitive
    return names - {"GITHUB_TOKEN"}, unbound


def extract_wf_secret_refs(
    wf_dir: Path, unbound: list[str] | None = None
) -> tuple[dict[str, set[str]], list[str]]:
    """Return ({github environment: secret names its jobs reference}, `|| ''` fallbacks).

    A reference whose name is not static is reported in `unbound`.
    """
    by_env: dict[str, set[str]] = {}
    fallbacks: list[str] = []
    for wf in _yaml_files(wf_dir):
        try:
            doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            fallbacks.append(f"{wf.name}:yaml_error")
            continue
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        if not isinstance(jobs, dict):
            fallbacks.append(f"{wf.name}:yaml_error")  # not a workflow mapping
            continue
        top_strings = _walk_strings({k: v for k, v in doc.items() if k != "jobs"})
        found = _FALLBACK_RE.findall("\n".join(top_strings))
        fallbacks.extend(f"{wf.name}:{n.upper()}" for n in found)
        top_refs, computed = _secret_refs(top_strings)
        if top_refs:
            by_env.setdefault(UNSCOPED, set()).update(top_refs)
        for jbody in jobs.values():
            if not isinstance(jbody, dict):
                fallbacks.append(f"{wf.name}:yaml_error")
                continue
            env_name = str(jbody.get("environment") or "").strip()
            strings = _walk_strings(jbody)
            found = _FALLBACK_RE.findall("\n".join(strings))
            fallbacks.extend(f"{wf.name}:{n.upper()}" for n in found)
            refs, job_computed = _secret_refs(strings)
            computed = computed or job_computed
            if refs or env_name:
                by_env.setdefault(env_name or UNSCOPED, set()).update(refs)
        if computed and unbound is not None:
            unbound.append(f"{wf.name}:unbound_secrets_reference")
    return by_env, sorted(set(fallbacks))


def compute_gh_env_key_diffs(
    env_key_names: Mapping[str, Sequence[str]],
    wf_ref_names: Mapping[str, AbstractSet[str]],
) -> tuple[list[str], list[str]]:
    """Return sorted (gh_env_orphans, wf_unpopulated_secrets) across GitHub environments."""
    orphans = sorted(
        f"{env}:{name}"
        for env, names in env_key_names.items()
        for name in set(names) - set(wf_ref_names.get(env, ()))
    )
    unpopulated = sorted(
        f"{env}:{name}"
        for env, rnames in wf_ref_names.items()
        if env in env_key_names or env == "<repo_unscoped>"
        for name in set(rnames) - set(env_key_names.get(env, ()))
    )
    return orphans, unpopulated


def _stack_variables(root: Path, stack: str) -> tuple[dict[str, bool], list[str]]:
    """Return ({variable: required (no default)}, errors) from the stack HCL variable blocks.

    Values supplied through *.tfvars files are not modelled; CI passes everything as TF_VAR_*.
    """
    from lib.formal.parsers import hcl_unquote, load_hcl_file

    out: dict[str, bool] = {}
    tfs = sorted((root / stack).glob("*.tf"))
    if not tfs:
        return out, [f"stack_missing:{stack}"]
    for tf in tfs:
        try:
            doc = load_hcl_file(tf)
        except ValueError as exc:
            return out, [f"stack_unparsable:{stack}:{exc}"]
        for block in doc.get("variable") or ():
            for name, body in block.items():
                out[str(hcl_unquote(name))] = not (isinstance(body, dict) and "default" in body)
    return out, []


def _mask(text: str) -> str:
    """Blank quoted text, keeping the length."""
    return _QUOTED_RE.sub(lambda m: "_" * len(m[0]), text)


def _shell_lines(script: str) -> tuple[list[tuple[str, bool]], bool]:
    """Return ([(logical line, is data)], whether a data region never closes).

    Heredoc bodies and multi-line single-quoted text are data: they do not change the shell
    state, but a wrapper or tofu call inside them still counts.
    """
    out: list[tuple[str, bool]] = []
    end = ""
    for line in script.replace("\\\n", " ").splitlines():
        data = bool(end)
        if data and (line.strip() == end or (end == "'" and "'" in line)):
            end = ""
        if line.lstrip().startswith("#"):
            continue
        out.append((line, data))
        if data:
            continue
        here = _HEREDOC_RE.search(_mask(line))  # a `<<` inside quotes starts nothing
        shift = here and "((" in line[: here.start()]  # nor does an arithmetic shift
        word = here and not shift and _HEREDOC_RE.match(line, here.start())
        if word:
            end = word[1]
        elif "'" in _QUOTED_RE.sub("", line.split(" #", 1)[0]):
            end = "'"
    return out, bool(end)


def _statements(line: str) -> Iterator[tuple[str, str, str]]:
    """Yield (separator before, statement, statement with quoted text masked)."""
    masked = _mask(line)
    start, sep = 0, ""
    for m in _SEPARATOR_RE.finditer(masked):
        yield sep, line[start : m.start()], masked[start : m.start()]
        start, sep = m.end(), m[0]
    yield sep, line[start:], masked[start:]


_State = set[tuple[str, str]]  # ("env", name): exported; ("shell", name): has a value to export


def _track_shell(state: _State, blocks: list[list[_State | None]], words: list[str], masked: str):
    """Apply one statement to the TF_VAR state: block nesting, then export, unset, assignment."""
    tokens = masked.split()
    opened = tokens.count("{")
    while tokens and tokens[0] in ("then", "do", "else", "elif", "!", "time", "{"):
        if tokens[0] in ("else", "elif") and blocks:  # the next branch starts from the entry
            entry, other = blocks[-1]
            blocks[-1][1] = set(state) if other is None else other & state
            state.clear()
            state.update(entry or ())
        tokens = tokens[1:]
    head = tokens[0] if tokens else ""
    closers = int(head in ("fi", "done", "esac")) + tokens.count("}")
    for _ in range(min(closers, len(blocks))):  # keep only what every path through has
        entry, other = blocks.pop()
        state &= (entry or set()) if other is None else (entry or set()) & other
    if head in ("if", "for", "while", "until", "case", "select"):
        blocks.append([set(state), None])
    blocks.extend([set(state), None] for _ in range(opened))
    while words and words[0] in ("then", "do", "else"):
        words = words[1:]
    if words[:1] == ["unset"] or words[:2] == ["export", "-n"]:
        kinds = ("env", "shell") if words[0] == "unset" else ("env",)
        state -= {(k, w) for k in kinds for w in words[1:]}
    elif words[:1] == ["export"]:
        for name, eq, _value in (w.partition("=") for w in words[1:]):
            if name.startswith("TF_VAR_") and (eq or ("shell", name) in state):
                state |= {("env", name), ("shell", name)}
    if m := _KEEPS_TF_VAR.match(masked):
        state.add(("shell", m[1]))


def _substituted(stmt: str) -> Iterator[str]:
    """The statement and each command substituted into it; single quotes do not expand."""
    plain = _ESCAPE_RE.sub("__", stmt)
    text = _QUOTED_RE.sub(lambda m: m[0] if m[0][0] == '"' else "_" * len(m[0]), plain)
    outer, *rest = text.split("`")
    for segment in (outer, *rest[::2]):  # the odd pieces are inside backticks
        yield from re.split(r"\$\((?!\()", segment)


def _words(command: str) -> list[str]:
    """Split on blanks outside quotes; the quotes stay."""
    return [command[m.start() : m.end()] for m in re.finditer(r"\S+", _mask(command))]


def _program(command: str) -> str:
    """The word that names what `command` runs, or "" when there is none."""
    for word in _words(command):
        if word in _PREFIXES or word.startswith(("-", "<", ">")):
            continue  # a keyword or wrapper command, a flag or a redirect
        if word.endswith(")") and "$" not in word:
            continue  # a `case` label
        if re.match(r"\w+\+?=\(", word):
            break  # an array literal
        if not re.match(r"\w+\+?=|\d+[smhd]?$", word):
            return "" if word.startswith(("[", "((")) else word
    return ""


def _computed_program(stmt: str) -> bool:
    """Whether a program or script in `stmt` is named by a variable or a glob."""
    names: list[str] = []
    for command in _substituted(stmt):
        head = _program(command)
        names.append(head)
        if head not in _BENIGN_HEADS:
            scripts = _SCRIPT_RE.finditer(command)
            names += [m[2] for m in scripts if not _NOEXEC_RE.search(m[1])]
    return any(re.search(r"[$*?\[]", n.strip("\"'").rsplit("/", 1)[-1]) for n in names)


def _runs_a_stack(stmt: str) -> bool:
    """`<script> <command> stacks/x`, the wrapper's argument order, under another script name."""
    for command in re.split(r"\$\(|`", stmt):
        words = [w.strip("\"'()") for w in _words(command)]
        for k in range(2, len(words)):
            script, verb, path = words[k - 2], words[k - 1], words[k].removeprefix("./")
            runs = script.startswith("$") or script.endswith(".sh") or "/" in script
            if (
                path.startswith("stacks/")
                and (verb in _TF_CMDS or verb.startswith("$"))
                and (runs or words[k - 3 : k - 2] == ["bash"])
                and "=" not in script
                and script.rsplit("/", 1)[-1] != _WRAPPER  # judged by the mention rule
            ):
                return True
    return False


def _unbindable(stmt: str, words: list[str]) -> list[str]:
    """Why `stmt` could run tofu outside the calls the scan bound."""
    why: list[str] = []
    while words and words[0] in ("then", "do", "else"):
        words = words[1:]
    head = words[0] if words else ""
    if head == "cp":
        files = [w.rsplit("/", 1)[-1] for w in words[1:] if not w.startswith("-")]
        if _WRAPPER in files[:-1] and "." in files[-1] and files[-1] != _WRAPPER:
            why.append("wrapper_copied_under_another_name")
    plain = _ESCAPE_RE.sub("__", stmt)
    if head in _BENIGN_HEADS and "$(" not in plain and "`" not in plain:
        return why
    subcommands = (m[1].strip("\"'") for m in _TOFU_RE.finditer(stmt))
    why += ["direct_tofu_not_modelled" for sub in subcommands if sub not in _SAFE_TOFU]
    if _runs_a_stack(stmt):
        why.append("unbound_stack_command")
    return why


def lex_run(
    script: str, inherited: AbstractSet[str] = frozenset()
) -> tuple[list[tuple[str, str, frozenset[str]]], list[str]]:
    """Scan a `run:` block in order: ([(command, stack, TF_VAR names tofu sees there)], errors).

    `inherited` are the TF_VAR names the step starts with (workflow, job and step `env:`).
    """
    state: _State = {("env", n) for n in inherited}
    blocks: list[list[_State | None]] = []  # [state at entry, after the earlier branches]
    chain: _State | None = None  # state before the first `&&`, `||` or `|`
    calls: list[tuple[str, str, frozenset[str]]] = []
    lines, unclosed = _shell_lines(script)
    errors = ["unclosed_heredoc_or_quote"] if unclosed else []
    for line, data in lines:
        for sep, stmt, masked in _statements(line):
            words = stmt.translate(_SPLIT).split()
            lead = 0
            while lead < len(words) and "=" in words[lead] and words[lead][0].isalpha():
                lead += 1
            assigns = {w.split("=", 1)[0] for w in words[:lead] if w.startswith("TF_VAR_")}
            if not data:
                if sep == ";" and chain is not None:
                    state &= chain
                    chain = None
                elif sep not in ("", ";") and chain is None:
                    chain = set(state)  # what follows may not run
                _track_shell(state, blocks, words[lead:], masked)
            elif words[lead : lead + 1] == ["unset"]:  # an unset in a heredoc fed to a shell
                state -= {(kind, w) for kind in ("env", "shell") for w in words[lead + 1 :]}
            hits = [i for i, w in enumerate(words) if w.rsplit("/", 1)[-1] == _WRAPPER]
            ok = 0
            for i in hits:
                if (i == lead or words[i - 1] in ("bash", "sh")) and i + 1 < len(words):
                    ok += 1
                    cmd = words[i + 1]
                    paths = (w.removeprefix("./") for w in words[i + 2 :])
                    stack = next((w for w in paths if w.startswith("stacks/")), "")
                    if cmd in _NO_TF_CMDS:
                        continue
                    if cmd in _TF_CMDS or cmd.startswith("$"):
                        if stack.startswith("stacks/"):
                            exported = {n for kind, n in state if kind == "env"}
                            calls.append((cmd, stack, frozenset(exported | assigns)))
                        else:
                            errors.append(f"wrapper_call_without_literal_stack:{cmd}")
                    else:
                        errors.append(f"unknown_wrapper_command:{cmd}")
            if _WRAPPER in stmt and ok != stmt.count(_WRAPPER):
                nested = "$(" in stmt or "`" in stmt  # a call can hide inside echo "$(...)"
                if nested or not (words[lead:] and words[lead] in _BENIGN_HEADS):
                    errors.append(f"unrecognised_wrapper_mention:{stmt.strip()[:60]}")
            why = _unbindable(stmt, words[lead:])
            piped = sep == "|" and words[lead : lead + 1] in (["bash"], ["sh"])
            if piped and all(w.startswith("-") for w in words[lead + 1 :]):
                why.append("shell_reads_its_script_from_a_pipe")
            if not data and _computed_program(stmt):
                why.append("program_not_literal")
            errors.extend(f"{w}:{stmt.strip()[:60]}" for w in why)
        if chain is not None and not data and not line.rstrip().endswith(("&&", "||", "|")):
            state &= chain  # the chain ends with its line
            chain = None
    return calls, errors


def _as_dict(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _tf_var_keys(env: Any) -> set[str]:
    return {k for k in _as_dict(env) if isinstance(k, str) and k.startswith("TF_VAR_")}


def _holds_wrapper(env: Any) -> bool:
    return any(_WRAPPER in str(v) for v in _as_dict(env).values())


def _composite_action_is_modelled(action: Path) -> bool:
    """A composite action may not run tofu in any form: its boundary would not be extracted."""
    text = action.read_text(encoding="utf-8")
    try:
        steps = _as_dict(_as_dict(yaml.safe_load(text)).get("runs")).get("steps") or []
    except yaml.YAMLError:
        return False
    if _WRAPPER in text or not isinstance(steps, list):
        return False
    return not any(any(lex_run(str(_as_dict(step).get("run") or ""))) for step in steps)


def _steps(wf: Path, job: str, body: dict[str, Any], errs: list[str]) -> Iterator[dict[str, Any]]:
    steps = body.get("steps") or []
    if not isinstance(steps, list):
        errs.append(f"malformed_steps:{wf.name}:{job}")
        return
    for step in steps:
        if isinstance(step, dict):
            yield step
        else:
            errs.append(f"malformed_step:{wf.name}:{job}")


def add_b3(g: Any, root: Path) -> None:
    """Add `B3.<workflow>/<job>/<stack>` per wrapper call, plus the not-modelled-form errors."""
    stacks: dict[str, dict[str, bool]] = {}

    def err(msg: str) -> None:
        g.errors.append((*_GATE, f"B3:{msg}"))

    for action in sorted((root / ".github" / "actions").glob("**/action.y*ml")):
        if not _composite_action_is_modelled(action):
            err(f"composite_action_not_modelled:{action.relative_to(root)}")
    for wf in workflow_files(root):
        try:
            doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        except yaml.YAMLError:
            continue  # reported once by the B1 pass
        jobs = _as_dict(_as_dict(doc).get("jobs"))
        for job, body in jobs.items():
            if not isinstance(body, dict):
                continue
            if "uses" in body:
                err(f"reusable_workflow_job_not_modelled:{wf.name}:{job}")
            base = _tf_var_keys(_as_dict(doc).get("env")) | _tf_var_keys(body.get("env"))
            per_stack: dict[str, list[set[str]]] = {}
            errs: list[str] = []
            if _holds_wrapper(_as_dict(doc).get("env")) or _holds_wrapper(body.get("env")):
                errs.append(f"wrapper_path_in_env:{wf.name}:{job}")
            for step in _steps(wf, job, body, errs):
                if _holds_wrapper(step.get("env")):
                    errs.append(f"wrapper_path_in_env:{wf.name}:{job}")
                inherited = base | _tf_var_keys(step.get("env"))
                calls, lex_errs = lex_run(str(step.get("run") or ""), inherited)
                errs.extend(f"{wf.name}:{job}:{e}" for e in lex_errs)
                if calls and "working-directory" in step:
                    errs.append(f"working_directory_not_modelled:{wf.name}:{job}")
                by_stack: dict[str, set[str]] = {}
                for _cmd, stack, exported in calls:  # every call of the step must be covered
                    names = set(exported)
                    by_stack[stack] = by_stack[stack] & names if stack in by_stack else names
                for stack, names in by_stack.items():
                    per_stack.setdefault(stack, []).append(names)
            for e in errs:
                err(e)
            for stack, step_sets in sorted(per_stack.items()):
                if stack not in stacks:
                    stacks[stack], verrs = _stack_variables(root, stack)
                    for e in verrs:
                        err(e)
                for n, names in enumerate(step_sets):
                    b = f"B3.{wf.stem}/{job}/{stack}" + (f"#{n}" if len(step_sets) > 1 else "")
                    g.boundaries.add(b)
                    for v in sorted(names):
                        g.add("env_prod", (b, v), f"{wf.name}:{job}")
                    for name, required in sorted(stacks[stack].items()):
                        why = f"{stack}:variable.{name}"
                        if required or f"TF_VAR_{name}" in names:  # an unset default is the default
                            g.add("env_cons", (b, f"TF_VAR_{name}"), why)
                        if required:
                            g.add("env_req", (b, f"TF_VAR_{name}"), f"{why}:no default")
