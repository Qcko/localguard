from __future__ import annotations

import json
import os
import re
import shlex
import sys
import tomllib
from dataclasses import dataclass, replace
from io import StringIO
from pathlib import Path

from . import deps as deps_mod


SPEC_PATTERN = re.compile(r"^(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+(?:[@=]{1,2}[A-Za-z0-9._+\-]+)?$")

_GATED_TOOLS = {"Bash", "PowerShell"}

# Fetch-and-execute detection (issue: AgentJacking-class injection). These are
# non-package RCE primitives the supply-chain audit never sees -- a downloader
# piped straight into an interpreter, or the output of a download eval'd via
# command substitution / Invoke-Expression. Blocked unless the operator opts
# out for the session with LOCALGUARD_ALLOW_SHELL_PIPE.
#
# This layer is a denylist of known-bad shapes: best-effort defense-in-depth
# against an attacker who controls the whole command string, NOT a complete
# gate. The real walls are the package audit (allowlist) and the harness
# permission prompts; keep this proportionate rather than chasing every reskin.
_DOWNLOADERS = r"curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm"
_INTERPRETERS = (
    r"bash|sh|zsh|ksh|dash|fish|python3?|node|nodejs|perl|ruby|php|pwsh|"
    r"powershell|iex|Invoke-Expression"
)
_DOWNLOADER_RE = re.compile(rf"\b(?:{_DOWNLOADERS})\b", re.IGNORECASE)
# Head-anchored so a downloader name inside an unrelated flag (`--curl-flag`)
# is not mistaken for a real downloader command.
_DOWNLOADER_HEAD_RE = re.compile(
    rf"^\s*(?:sudo\s+)?(?:{_DOWNLOADERS})\b", re.IGNORECASE
)
_INTERP_HEAD_RE = re.compile(rf"^\s*(?:sudo\s+)?(?:{_INTERPRETERS})\b", re.IGNORECASE)
_INTERPRETER_SET = {
    "bash", "sh", "zsh", "ksh", "dash", "fish", "python", "python3", "node",
    "nodejs", "perl", "ruby", "php", "pwsh", "powershell", "iex",
    "invoke-expression",
}
# Exec-wrappers that pass their tail through to a real command, so the
# interpreter can hide behind them (`curl x | xargs bash`, `... | timeout 5 sh`).
_EXEC_WRAPPER_SET = {
    "sudo", "xargs", "env", "timeout", "nohup", "command", "stdbuf",
    "setsid", "nice", "ionice",
}
_FETCH_SUBST_EXEC_RE = re.compile(
    rf"\b(?:bash|sh|zsh|python3?|node|perl|ruby|pwsh|powershell)\b\s+-c\b"
    rf"[^\n]*\$\(\s*(?:{_DOWNLOADERS})\b",
    re.IGNORECASE,
)
# Process substitution: `bash <(curl ...)` -- interpreter head, download in args.
_PROC_SUBST_EXEC_RE = re.compile(
    rf"\b(?:{_INTERPRETERS})\b[^\n]*<\(\s*(?:{_DOWNLOADERS})\b", re.IGNORECASE
)
_IEX_DOWNLOAD_RE = re.compile(
    rf"\b(?:iex|Invoke-Expression)\b[^\n]*"
    rf"(?:DownloadString|DownloadFile|{_DOWNLOADERS})",
    re.IGNORECASE,
)
# Non-HTTP exfil / download LOLBins. A denylist is inherently incomplete --
# this is best-effort defense-in-depth, not a guarantee (see module note).
_LOLBIN_RES = (
    re.compile(r"/dev/(?:tcp|udp)/", re.IGNORECASE),
    re.compile(r"\bcertutil\b[^\n]*-(?:urlcache|verifyctl|f)\b", re.IGNORECASE),
    re.compile(r"\bbitsadmin\b[^\n]*/transfer\b", re.IGNORECASE),
    re.compile(r"\bStart-BitsTransfer\b", re.IGNORECASE),
    re.compile(r"\bn(?:c|cat)\b\s+[^\n|]*\b\d{2,5}\b", re.IGNORECASE),
)

# scp/rsync to a remote host. Checked per statement so a destination the user
# trusts (LOCALGUARD_TRUSTED_UPLOAD_HOSTS, set in the environment the agent is
# launched from -- never in the command text, which whoever writes the command
# controls) passes, while any other remote in the same command still blocks.
_REMOTE_COPY_RE = re.compile(r"\b(?:scp|rsync)\b", re.IGNORECASE)
_NESTED_REMOTE_COPY_RE = re.compile(r"[`(]\s*(?:sudo\s+)?(?:scp|rsync)\b", re.IGNORECASE)
_REMOTE_COPY_REDIRECT_RE = re.compile(r"\bRSYNC_(?:RSH|CONNECT_PROG)\b")
_REDIRECT_SHORT_FLAGS = set("oSFJe")
_VALUE_SHORT_FLAGS = set("iPlcB")
_WINDOWS_DRIVE_PATH_RE = re.compile(r"[A-Za-z]:[\\/]")
_TRUSTABLE_HOST_RE = re.compile(r"[A-Za-z0-9.\-]+")

# Network upload / POST-exfil: a downloader carrying a request body or file
# upload to an external host. Curl short flags are matched CASE-SENSITIVELY --
# `-D` (dump-header) and `-f`/`--fail` are reads and must not collide with the
# upload flags `-d`/`-F`. PowerShell flags are case-insensitive by language.
_CURL_UPLOAD_RE = re.compile(
    r"(?:^|\s)(?:"
    r"-d|--data(?:-raw|-binary|-ascii|-urlencode)?|"
    r"-F|--form|"
    r"-T|--upload-file|"
    r"--post-data|--post-file|--body-data|--body-file"
    r")(?:[=\s]|$)"
)
_PS_UPLOAD_RE = re.compile(
    r"(?:-InFile|-Body|-Form)\b|-Method\s+(?:Post|Put|Patch)\b",
    re.IGNORECASE,
)
_URL_HOST_RE = re.compile(
    r"https?://(?:[^/@\s'\"]*@)?([^/:\s'\"]+)", re.IGNORECASE
)
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"}


@dataclass(frozen=True)
class ExtractedInstall:
    ecosystem: str
    specs: list[str]
    profile_hint: str | None = None
    profile_reason: str | None = None
    block_reason: str | None = None
    tolerate_unresolved: bool = False


def _parse_payload(text: str) -> dict | None:
    text = text.strip()
    if not text:
        return None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _looks_unresolved(exc: Exception) -> bool:
    """A registry resolution miss (package does not exist) vs a real error.
    Only a genuine 'not found' is safe to pass through -- network/other
    failures must still fail closed."""
    msg = str(exc).lower()
    return "resolve" in msg or "no tarball" in msg or "no downloadable artifact" in msg


def run_hook(stdin_text: str, stderr=sys.stderr, stdout=sys.stdout) -> int:
    payload = _parse_payload(stdin_text)
    if payload is None or payload.get("tool_name") not in _GATED_TOOLS:
        return 0
    command = (payload.get("tool_input") or {}).get("command") or ""
    cwd = payload.get("cwd") or os.getcwd()
    danger = detect_dangerous_patterns(command)
    if danger:
        for reason in danger:
            stderr.write(f"[localguard] BLOCK (shell): {reason}\n")
        stderr.write(
            "[localguard] refusing remote-driven execution/exfil. Stage to a "
            "file and audit it first -- or, if you trust this exact command, "
            "set an opt-out in the environment the agent is launched from "
            "(a prefix in the command text is not seen by this hook): "
            "LOCALGUARD_ALLOW_SHELL_PIPE=1 (fetch-and-execute), "
            "LOCALGUARD_ALLOW_NET_UPLOAD=1 (uploads/exfil transports), or "
            "LOCALGUARD_TRUSTED_UPLOAD_HOSTS=<host,...> to let scp/rsync reach "
            "only those hosts.\n"
        )
        return 2
    installs = extract_installs(command, cwd=cwd)
    if not installs:
        return 0
    blockers: list[str] = []
    for install in installs:
        if install.block_reason and not install.specs:
            stderr.write(f"[localguard] BLOCK ({install.ecosystem}): {install.block_reason}\n")
            blockers.append(f"({install.ecosystem}): {install.block_reason}")
            continue
        for spec in install.specs:
            try:
                node = deps_mod.audit_tree(spec, ecosystem=install.ecosystem, profile=install.profile_hint, profile_reason=install.profile_reason)
            except Exception as exc:
                if install.tolerate_unresolved and _looks_unresolved(exc):
                    stdout.write(
                        f"[localguard] SKIP {spec} ({install.ecosystem}): not a "
                        f"registry package -- likely a local/aliased command "
                        f"(e.g. `npx tsc`), nothing to fetch\n"
                    )
                    continue
                stderr.write(f"[localguard] BLOCK {spec} ({install.ecosystem}): preflight error: {exc}\n")
                blockers.append(f"{spec} ({install.ecosystem}): preflight-error")
                continue
            status = node.composed_status
            if node.blocked:
                stderr.write(f"[localguard] BLOCK {spec} ({install.ecosystem}) status={status}\n")
                stderr.write(deps_mod.render_tree(node) + "\n")
                role_typicality_line = _role_typicality_summary(node)
                if role_typicality_line:
                    stderr.write(role_typicality_line + "\n")
                if _has_only_first_encounter_blockers(node):
                    stderr.write(f"  -> run `localguard accept --with-deps {spec}` to baseline this closure\n")
                blockers.append(f"{spec} ({install.ecosystem}): {status}")
            else:
                stdout.write(f"[localguard] OK {spec} ({install.ecosystem}) status={status}\n")
    if blockers:
        stderr.write("[localguard] blocked install: " + "; ".join(blockers) + "\n")
        return 2
    return 0


def _role_typicality_summary(node) -> str:
    """One-line breakdown of role-typicality for low-score blocked nodes.

    Helps the user decide whether to force-accept: a high share with a
    blocked-role-typical library status means the findings match the
    package's documented role and force-acceptance is likely safe after
    a quick look at any role-atypical findings. A low share or a
    blocked-suspicious status means the deductions land on strict
    surfaces and warrant real review.
    """
    fragments: list[str] = []
    for n in _walk_tree(node):
        v = n.verdict
        if not v or v.status != "low-score":
            continue
        if v.library_status is None:
            continue
        spec = f"{n.name}=={n.version or '?'}"
        if v.library_status == "blocked-role-typical":
            advice = (
                f"most deductions are surfaces this role inherently uses -- "
                f"`localguard accept {spec}` is likely safe after a quick read of "
                f"the strict-surface findings"
            )
        else:
            advice = (
                f"role-atypical deductions dominate -- read the report carefully "
                f"before considering `localguard accept {spec}`"
            )
        fragments.append(
            f"  -> {spec}: {v.library_status} "
            f"(role_typical_share={v.role_typical_share:.0%}); "
            f"`localguard inspect {spec} --pretty` to review. "
            f"{advice}."
        )
    return "\n".join(fragments)


def _has_only_first_encounter_blockers(node) -> bool:
    for n in _walk_tree(node):
        if n.cycle or n.truncated:
            continue
        own = n.verdict.status if n.verdict else None
        if own in {"safe", "first-encounter-accepted", "first-encounter-needs-accept", None}:
            continue
        return False
    return True


def _walk_tree(node):
    yield node
    for c in node.children:
        yield from _walk_tree(c)


def extract_installs(command: str, cwd: str | None = None) -> list[ExtractedInstall]:
    installs: list[ExtractedInstall] = []
    for fragment in _split_chained(command):
        try:
            tokens = shlex.split(fragment, posix=False)
        except ValueError:
            continue
        if not tokens:
            continue
        install = _classify(tokens, cwd)
        if install is None:
            continue
        remote = _remote_source_reason(tokens)
        if remote and not install.block_reason:
            install = replace(install, specs=[], block_reason=remote)
        if install.specs or install.block_reason:
            installs.append(install)
    return installs


_REMOTE_SOURCE_RE = re.compile(
    r"^(?:(?:git|hg|svn|bzr)\+|https?://|git://|ssh://)", re.IGNORECASE
)


def _remote_source_reason(tokens: list[str]) -> str | None:
    """A VCS / URL install target installs and runs arbitrary code the
    registry audit never sees. Only reached for recognized install verbs
    (callers pass `_classify`-accepted fragments), so a bare `curl https://...`
    is unaffected. Local archives (`./dist/x.whl`) are left alone."""
    hits = [
        t for t in (_strip_surrounding_quotes(x) for x in tokens)
        if _REMOTE_SOURCE_RE.match(t)
    ]
    if not hits:
        return None
    return (
        f"remote/unauditable install source(s) {hits} -- stage and review "
        f"before installing"
    )


def _split_chained(command: str) -> list[str]:
    parts = re.split(r"\s*(?:&&|\|\||\||;)\s*", command)
    return [p.strip() for p in parts if p.strip()]


_REDIRECT_TOKEN = re.compile(r"^\d*[<>]+&?\d*$")


def _classify(tokens: list[str], cwd: str | None = None) -> ExtractedInstall | None:
    head = tokens[0].lower()
    # Runner-style verbs imply "fetch and run as a standalone tool" -- the
    # user's deliberate choice of invocation is a strong signal that the
    # target is a server/tool, not a library import. Apply mcp-server profile.
    if head == "uvx":
        return ExtractedInstall(ecosystem="pypi", specs=_specs_after_flags(tokens[1:]), profile_hint="mcp-server", profile_reason="install-verb: uvx")
    if head == "pipx" and len(tokens) >= 2 and tokens[1].lower() in {"install", "run"}:
        verb = f"pipx {tokens[1].lower()}"
        return ExtractedInstall(ecosystem="pypi", specs=_specs_after_flags(tokens[2:]), profile_hint="mcp-server", profile_reason=f"install-verb: {verb}")
    if head == "uv" and len(tokens) >= 3 and tokens[1].lower() == "tool" and tokens[2].lower() in {"install", "run"}:
        verb = f"uv tool {tokens[2].lower()}"
        return ExtractedInstall(ecosystem="pypi", specs=_specs_after_flags(tokens[3:]), profile_hint="mcp-server", profile_reason=f"install-verb: {verb}")
    if head == "npx" and len(tokens) >= 2:
        return _classify_npx(tokens[1:], cwd)
    if head == "bunx" and len(tokens) >= 2:
        return _classify_npx(tokens[1:], cwd)
    if head in {"npm", "pnpm"} and len(tokens) >= 3 and tokens[1].lower() == "exec":
        return _classify_npx(tokens[2:], cwd)
    if head in {"pnpm", "yarn"} and len(tokens) >= 3 and tokens[1].lower() == "dlx":
        return _classify_npx(tokens[2:], cwd)
    # Regular install verbs -- profile defaults to plugin; later auto-detect
    # passes (name convention, content) may still upgrade to mcp-server.
    if head in {"pip", "pip3"} and len(tokens) >= 2 and tokens[1].lower() == "install":
        return ExtractedInstall(ecosystem="pypi", specs=_specs_after_flags(tokens[2:]))
    if head == "uv" and len(tokens) >= 2:
        sub = tokens[1].lower()
        if sub == "add":
            return ExtractedInstall(ecosystem="pypi", specs=_specs_after_flags(tokens[2:]))
        if sub == "pip" and len(tokens) >= 3 and tokens[2].lower() == "install":
            return ExtractedInstall(ecosystem="pypi", specs=_specs_after_flags(tokens[3:]))
        if sub == "pip" and len(tokens) >= 3 and tokens[2].lower() == "sync":
            files = _requirement_file_args(tokens[3:])
            if not files:
                return ExtractedInstall(
                    ecosystem="pypi",
                    specs=[],
                    block_reason=(
                        "`uv pip sync` invoked without a requirements file "
                        "argument -- nothing to audit"
                    ),
                )
            specs = _resolve_requirements_specs(cwd, files)
            if specs is None:
                return ExtractedInstall(
                    ecosystem="pypi",
                    specs=[],
                    block_reason=(
                        f"`uv pip sync` requirements file(s) "
                        f"{files!r} not readable from cwd={cwd!r} -- "
                        f"audit manually before running"
                    ),
                )
            if not specs:
                return None
            return ExtractedInstall(ecosystem="pypi", specs=specs, profile_reason="install-verb: uv pip sync")
        if sub in {"sync", "lock"}:
            verb = f"uv {sub}"
            specs = _resolve_uv_project_specs(cwd, tokens[1:])
            if specs is None:
                return ExtractedInstall(
                    ecosystem="pypi",
                    specs=[],
                    block_reason=(
                        f"`{verb}` invoked but no readable pyproject.toml "
                        f"found from cwd={cwd!r} -- audit declared "
                        f"dependencies manually before running"
                    ),
                )
            if not specs:
                return None
            return ExtractedInstall(ecosystem="pypi", specs=specs, profile_reason=f"install-verb: {verb}")
    if head in {"npm", "pnpm"} and len(tokens) >= 2:
        sub = tokens[1].lower()
        if sub in {"install", "i", "add"}:
            return ExtractedInstall(ecosystem="npm", specs=_specs_after_flags(tokens[2:]))
    if head == "yarn" and len(tokens) >= 2 and tokens[1].lower() == "add":
        return ExtractedInstall(ecosystem="npm", specs=_specs_after_flags(tokens[2:]))
    return None


_PEP508_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")

_REQ_FLAGS_WITH_VALUE = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable"}


def _requirement_file_args(tokens: list[str]) -> list[str]:
    """Positional arguments to `uv pip sync` are requirements files.
    Skip flag values and flags that don't name files."""
    files: list[str] = []
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in _REQ_FLAGS_WITH_VALUE:
            skip_next = True
            continue
        if tok.startswith("--") and "=" in tok:
            continue
        if tok.startswith("-"):
            continue
        files.append(tok)
    return files


def _resolve_requirements_specs(cwd: str | None, files: list[str], *, _seen: set[Path] | None = None) -> list[str] | None:
    """Read requirements files and return declared package names.
    Recurses one level into `-r other.txt` includes. Returns None if any
    listed file is unreadable (conservative BLOCK)."""
    if _seen is None:
        _seen = set()
    base = Path(cwd) if cwd else Path.cwd()
    names: list[str] = []
    seen_names: set[str] = set()

    def _add(name: str) -> None:
        key = name.lower()
        if key in seen_names:
            return
        seen_names.add(key)
        names.append(name)

    for raw in files:
        path = Path(raw)
        if not path.is_absolute():
            path = base / path
        try:
            path = path.resolve()
        except OSError:
            return None
        if path in _seen:
            continue
        _seen.add(path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            return None
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith(("-r ", "--requirement ")):
                nested = line.split(None, 1)[1].strip()
                nested_specs = _resolve_requirements_specs(str(path.parent), [nested], _seen=_seen)
                if nested_specs is None:
                    return None
                for n in nested_specs:
                    _add(n)
                continue
            if line.startswith("-"):
                continue
            spec = line.split(";", 1)[0].strip()  # drop env marker
            m = _PEP508_NAME.match(spec)
            if m:
                _add(m.group(1))
    return names


def _resolve_uv_project_specs(cwd: str | None, sub_tokens: list[str]) -> list[str] | None:
    """Read pyproject.toml from `cwd` (or --project / --directory override)
    and return the declared dependency names. Returns None if no pyproject
    is found or it cannot be parsed -- callers convert that into a BLOCK.
    """
    project_root = _find_uv_project_root(cwd, sub_tokens)
    if project_root is None:
        return None
    pyproject = project_root / "pyproject.toml"
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    names: list[str] = []
    seen: set[str] = set()

    def _collect(entries):
        if not isinstance(entries, list):
            return
        for entry in entries:
            if not isinstance(entry, str):
                continue
            m = _PEP508_NAME.match(entry)
            if not m:
                continue
            key = m.group(1).lower()
            if key in seen:
                continue
            seen.add(key)
            names.append(m.group(1))

    project = data.get("project") or {}
    _collect(project.get("dependencies"))
    for group in (project.get("optional-dependencies") or {}).values():
        _collect(group)
    for group in (data.get("dependency-groups") or {}).values():
        _collect(group)
    return names


def _find_uv_project_root(cwd: str | None, sub_tokens: list[str]) -> Path | None:
    override = _extract_uv_project_override(sub_tokens)
    if override is not None:
        candidate = Path(override)
        if not candidate.is_absolute() and cwd:
            candidate = Path(cwd) / candidate
        return candidate if (candidate / "pyproject.toml").is_file() else None
    start = Path(cwd) if cwd else Path.cwd()
    for parent in (start, *start.parents):
        if (parent / "pyproject.toml").is_file():
            return parent
    return None


def _extract_uv_project_override(sub_tokens: list[str]) -> str | None:
    i = 0
    while i < len(sub_tokens):
        tok = sub_tokens[i]
        if tok in {"--project", "--directory"} and i + 1 < len(sub_tokens):
            return sub_tokens[i + 1]
        if tok.startswith("--project=") or tok.startswith("--directory="):
            return tok.split("=", 1)[1]
        i += 1
    return None


def detect_dangerous_patterns(command: str) -> list[str]:
    """Non-package fetch-and-execute shapes the supply-chain audit can't see.

    Returns one reason per matched shape; empty when clean. Each shape has
    its own session opt-out: LOCALGUARD_ALLOW_SHELL_PIPE for fetch-and-execute,
    LOCALGUARD_ALLOW_NET_UPLOAD for network upload / POST-exfil.
    """
    reasons: list[str] = []
    if not os.environ.get("LOCALGUARD_ALLOW_SHELL_PIPE"):
        if _pipes_download_into_shell(command):
            reasons.append(
                "pipes downloaded content straight into a shell/interpreter "
                "(fetch-and-execute)"
            )
        if (
            _FETCH_SUBST_EXEC_RE.search(command)
            or _IEX_DOWNLOAD_RE.search(command)
            or _PROC_SUBST_EXEC_RE.search(command)
        ):
            reasons.append(
                "executes the output of a network download via command "
                "substitution / process substitution / Invoke-Expression"
            )
    if not os.environ.get("LOCALGUARD_ALLOW_NET_UPLOAD"):
        if _uploads_to_external_host(command):
            reasons.append(
                "uploads local data to an external host via a downloader "
                "(network exfiltration)"
            )
        if _uses_lolbin_transport(command):
            reasons.append(
                "uses a non-HTTP exfil/download transport "
                "(nc/scp/rsync/certutil/bitsadmin/dev-tcp)"
            )
    return reasons


def _uploads_to_external_host(command: str) -> bool:
    """True when a single command carries a request body / file upload to a
    non-local URL. Requires all three signals to co-occur in one fragment --
    downloader, upload flag, and a visible external host -- so reads
    (`curl -o f https://x`) and local POSTs (`curl -d {} http://127.0.0.1`)
    stay clean. A host hidden in a variable is not visible here and is not
    blocked; the injection case carries a literal attacker URL."""
    for fragment in re.split(r"&&|\|\||;|\||\n", command):
        if not _DOWNLOADER_RE.search(fragment):
            continue
        if not (_CURL_UPLOAD_RE.search(fragment) or _PS_UPLOAD_RE.search(fragment)):
            continue
        hosts = _URL_HOST_RE.findall(fragment)
        if any(h.lower() not in _LOCAL_HOSTS for h in hosts):
            return True
    return False


def _pipes_download_into_shell(command: str) -> bool:
    """True when a downloader stage sits upstream of an interpreter stage
    within one statement.

    Scoped to a single statement (split on && || ; newline) so an unrelated
    later pipe (`curl x -o f && cat f | bash f`) stays clean. Within the
    statement the downloader may be any number of stages upstream, so an
    intermediate decoder (`curl x | base64 -d | bash`) does not slip past.
    """
    for statement in re.split(r"&&|\|\||;|\n", command):
        stages = statement.split("|")
        downloaders = [i for i, s in enumerate(stages) if _DOWNLOADER_HEAD_RE.match(s)]
        if not downloaders:
            continue
        interpreters = [i for i, s in enumerate(stages) if _stage_runs_interpreter(s)]
        if interpreters and min(downloaders) < max(interpreters):
            return True
    return False


def _stage_runs_interpreter(stage: str) -> bool:
    """True when a pipe stage executes an interpreter, seeing through leading
    exec-wrappers (`xargs bash`, `timeout 5 sh`, `env FOO=bar bash`)."""
    try:
        tokens = shlex.split(stage, posix=False)
    except ValueError:
        tokens = stage.split()
    i = 0
    while i < len(tokens):
        token = tokens[i].lower()
        if token in _INTERPRETER_SET:
            return True
        if token not in _EXEC_WRAPPER_SET:
            return False
        i += 1
        while i < len(tokens) and (
            tokens[i].startswith("-") or tokens[i].isdigit() or "=" in tokens[i]
        ):
            i += 1
    return False


def _uses_lolbin_transport(command: str) -> bool:
    if any(rx.search(command) for rx in _LOLBIN_RES):
        return True
    trusted = _trusted_upload_hosts()
    return any(
        _copies_to_untrusted(fragment, trusted, depth=0)
        for fragment in re.split(r"&|\|\||;|\||\n", command)
    )


def _copies_to_untrusted(fragment: str, trusted: set[str], depth: int) -> bool:
    """Fail closed. A statement naming scp/rsync is examined wherever the
    program sits (after time/nice/sudo -u/...), and a quoted argument that
    itself mentions it (bash -c "...", a commit message) is examined as a
    statement of its own."""
    if not _REMOTE_COPY_RE.search(fragment):
        return False
    if depth > 3 or _NESTED_REMOTE_COPY_RE.search(fragment):
        return True
    tokens = _split_or_none(fragment.replace("\\", "/"))
    if tokens is None:
        return True
    start = _remote_copy_program_index(tokens)
    if start is not None and not _copies_only_to_trusted(fragment, tokens[start:], trusted):
        return True
    return any(
        _copies_to_untrusted(token, trusted, depth + 1)
        for token in tokens
        if re.search(r"\s", token)
    )


def _remote_copy_program_index(tokens: list[str]) -> int | None:
    for i, token in enumerate(tokens):
        if _program_name(token) in {"scp", "rsync"}:
            return i
    return None


def _program_name(token: str) -> str:
    return token.rsplit("/", 1)[-1].lower().removesuffix(".exe")


def _trusted_upload_hosts() -> set[str]:
    raw = os.environ.get("LOCALGUARD_TRUSTED_UPLOAD_HOSTS", "")
    return {h.strip().lower() for h in re.split(r"[,\s]+", raw) if h.strip()}


def _split_or_none(fragment: str) -> list[str] | None:
    try:
        return shlex.split(fragment, posix=True)
    except ValueError:
        return None


def _copies_only_to_trusted(fragment: str, args: list[str], trusted: set[str]) -> bool:
    """A copy with no remote at all is local and passes; otherwise every
    remote-looking argument must name a trusted host, and nothing in the
    statement may reroute the connection (-o/-S/-F/-J/-e, --rsh, RSYNC_RSH)."""
    is_rsync = _program_name(args[0]) == "rsync"
    remotes = [a for a in args[1:] if _looks_remote(a, is_rsync)]
    if not remotes:
        return True
    if not trusted or _redirects_connection(fragment, args):
        return False
    return all(_remote_host(a) in trusted for a in remotes)


def _looks_remote(token: str, is_rsync: bool) -> bool:
    if "://" in token or "::" in token:
        return True
    if ":" not in token or token.startswith("-"):
        return False
    return is_rsync or not _WINDOWS_DRIVE_PATH_RE.match(token)


def _remote_host(token: str) -> str | None:
    if "://" in token:
        return None
    host = token.split(":", 1)[0].rsplit("@", 1)[-1].lower()
    return host if _TRUSTABLE_HOST_RE.fullmatch(host) and len(host) > 1 else None


def _redirects_connection(fragment: str, args: list[str]) -> bool:
    if _REMOTE_COPY_REDIRECT_RE.search(fragment):
        return True
    return any(t.startswith("--rsh") or t == "-" or _short_flags_redirect(t) for t in args)


def _short_flags_redirect(token: str) -> bool:
    """Read a short-flag cluster up to its first value-taking flag, so the
    glued value of -i/-P/-l/-c (a key path) is not mistaken for flags."""
    if not re.match(r"-[A-Za-z0-9]", token):
        return False
    for flag in token[1:]:
        if flag in _REDIRECT_SHORT_FLAGS:
            return True
        if flag in _VALUE_SHORT_FLAGS:
            return False
    return False


def _classify_npx(args: list[str], cwd: str | None) -> ExtractedInstall | None:
    explicit, run_target = _npx_packages(args)
    specs: list[str] = []
    for pkg in explicit:
        norm = _normalize_spec(_strip_surrounding_quotes(pkg))
        if norm is not None:
            specs.append(norm)
    # A bare `npx <tool>` resolving to a locally-installed binary is a local
    # tool run (npx eslint / tsc / vite), not a remote fetch -- skip it. An
    # explicit `-p <pkg>` is always remote-resolved, so it is audited even
    # when a same-named local bin exists.
    if not explicit and run_target is not None:
        if not _local_bin_exists(_bin_name(run_target), cwd):
            norm = _normalize_spec(_strip_surrounding_quotes(run_target))
            if norm is not None:
                specs.append(norm)
    if not specs:
        return None
    verb = "npx -y" if _has_yes_flag(args) else "npx"
    # The run target is a command name that may not be an npm package (e.g.
    # `npx tsc` -> the `typescript` package). When it came from the run target
    # alone, tolerate a registry miss as pass-through rather than a hard block.
    return ExtractedInstall(
        ecosystem="npm",
        specs=specs,
        profile_hint="mcp-server",
        profile_reason=f"install-verb: {verb}",
        tolerate_unresolved=not explicit,
    )


_NPX_PACKAGE_FLAGS = {"-p", "--package"}
_NPX_VALUE_FLAGS = _NPX_PACKAGE_FLAGS | {"-c", "--call"}


def _npx_packages(args: list[str]) -> tuple[list[str], str | None]:
    """Split npx args into explicit `-p <pkg>` packages and the run target
    (the first bare positional -- the command npx will fetch-and-run)."""
    explicit: list[str] = []
    run_target: str | None = None
    expect_package = False
    skip_value = False
    for tok in args:
        if expect_package:
            explicit.append(tok)
            expect_package = False
            continue
        if skip_value:
            skip_value = False
            continue
        if tok in _NPX_PACKAGE_FLAGS:
            expect_package = True
            continue
        if tok.startswith(("--package=",)):
            explicit.append(tok.split("=", 1)[1])
            continue
        if tok in _NPX_VALUE_FLAGS:
            skip_value = True
            continue
        if tok.startswith("-"):
            continue
        run_target = tok
        break  # remaining positionals are args to the tool, not packages
    return explicit, run_target


def _bin_name(spec: str) -> str:
    """Best-effort command name for a run target: drop a version suffix and
    take the basename of a scoped spec (`@scope/foo@1` -> `foo`)."""
    name, _version = _split_name_version(_strip_surrounding_quotes(spec))
    return name.rsplit("/", 1)[-1]


def _local_bin_exists(cmd: str, cwd: str | None) -> bool:
    if not cmd:
        return False
    start = Path(cwd) if cwd else Path.cwd()
    for parent in (start, *start.parents):
        bindir = parent / "node_modules" / ".bin"
        if any((bindir / f"{cmd}{ext}").exists() for ext in ("", ".cmd", ".ps1")):
            return True
    return False


def _has_yes_flag(args: list[str]) -> bool:
    return any(t in {"-y", "--yes"} for t in args)


def _specs_after_flags(args: list[str]) -> list[str]:
    specs: list[str] = []
    skip_next = False
    for token in args:
        if skip_next:
            skip_next = False
            continue
        if _REDIRECT_TOKEN.match(token):
            break  # shell redirection -- anything after is not pkg args
        token = _strip_surrounding_quotes(token)
        if token.startswith("-"):
            if token in {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-t", "--target"}:
                skip_next = True
            continue
        normalized = _normalize_spec(token)
        if normalized is None:
            continue
        specs.append(normalized)
    return specs


def _strip_surrounding_quotes(token: str) -> str:
    # shlex.split(posix=False) preserves surrounding quotes -- callers
    # quote PEP 508 specs like "piper-tts>=1.4.2" to keep the shell from
    # eating the `>`, and the quotes ride along into the token.
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
        return token[1:-1]
    return token


_NAME_END_RE = re.compile(r"[=<>~^!@]")
_VERSION_OPERATOR_CHARS = set("=<>~^!")


def _normalize_spec(token: str) -> str | None:
    """Return the form to pass downstream, or None if the token is not a
    registry identifier. Exact-pin forms (`pkg==X`, npm `pkg@1.2.3`) are
    preserved so audit_tree pins the audited version; range / inequality
    forms (`>=`, `^`, `~`, ...) are stripped to the bare name and
    audit_tree resolves the latest matching version."""
    name, version = _split_name_version(token)
    if not _looks_like_registry_spec(name):
        return None
    if version is None:
        return name
    if _is_literal_version(version):
        return token
    return name


def _split_name_version(token: str) -> tuple[str, str | None]:
    if token.startswith("@"):
        at_idx = token.find("@", 1)
        if at_idx == -1:
            return token, None
        return token[:at_idx], token[at_idx + 1 :]
    m = _NAME_END_RE.search(token)
    if not m:
        return token, None
    return token[: m.start()], token[m.start() :]


def _is_literal_version(version: str) -> bool:
    """A literal version part has no range operators. npm: bare `X.Y.Z`.
    pypi exact pin: leading `==` followed by no further operator chars."""
    if not any(c in _VERSION_OPERATOR_CHARS for c in version):
        return True  # npm `pkg@1.2.3` form
    if version.startswith("==") and not any(c in _VERSION_OPERATOR_CHARS for c in version[2:]):
        return True  # pypi exact pin
    return False


def _looks_like_registry_spec(token: str) -> bool:
    if any(sep in token for sep in ("/", "\\", ":")) and not token.startswith("@"):
        return False
    if token.endswith((".txt", ".whl", ".tar.gz", ".tgz")):
        return False
    if token in {".", ".."}:
        return False
    return bool(SPEC_PATTERN.match(token))


def main_entry() -> int:
    return run_hook(sys.stdin.read())


def render_to_string(stdin_text: str) -> tuple[int, str, str]:
    out, err = StringIO(), StringIO()
    code = run_hook(stdin_text, stderr=err, stdout=out)
    return code, out.getvalue(), err.getvalue()
