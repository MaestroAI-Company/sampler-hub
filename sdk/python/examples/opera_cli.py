"""Opera CLI - lightweight Maestro coding assistant built on the Sampler Python SDK."""

import argparse
import asyncio
import base64
import difflib
import getpass
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser

APP_ID = "ai.maestro.opera-cli"
NOTES_COLLECTION = f"app:{APP_ID}:notes"
DEFAULT_SCOPES = "providers,app"
SKIP_DIRS = {".git", "node_modules", "target", "__pycache__", ".expo", "dist"}
MAX_READ_LINES = 250
MAX_SHELL_BYTES = 8192
MAX_TOOL_TURNS = 8
EFFORT_LEVELS = ("off", "low", "medium", "high")
SPINNER_FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

SYSTEM_PROMPT = (
    "You are Maestro, a concise coding assistant running through Opera CLI and Sampler Hub. "
    "Inspect relevant files before editing, keep changes minimal, and summarize results briefly."
)

#enable ansi colors on windows terminals
if sys.platform == "win32":
    os.system("")

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
RED = "\x1b[31m"
GREEN = "\x1b[32m"
YELLOW = "\x1b[33m"
CYAN = "\x1b[36m"

#allow running directly without pip install
SDK_SRC = Path(__file__).resolve().parent.parent / "src"
if SDK_SRC.is_dir() and str(SDK_SRC) not in sys.path:
    sys.path.insert(0, str(SDK_SRC))

try:
    from sampler_client import HubClient, PairedHub, SyncRecord
except ImportError as exc:
    sys.exit(f"sampler_client not built ({exc}). Run: python sdk/python/build.py")

TOOLS_SCHEMA = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List files inside the current workspace directory.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative directory path (defaults to '.').",
                    }
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read lines from a text file in the workspace (max 250 lines).",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative file path."},
                    "start_line": {"type": "integer", "description": "1-indexed start line."},
                    "end_line": {"type": "integer", "description": "1-indexed end line."},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "edit_file",
            "description": "Replace an exact substring in a workspace file (asks user approval).",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative file path."},
                    "old_text": {"type": "string", "description": "Exact existing text to replace."},
                    "new_text": {"type": "string", "description": "Replacement text."},
                },
                "required": ["path", "old_text", "new_text"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": "Execute a shell command in the workspace (asks user approval).",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Shell command to run."},
                },
                "required": ["command"],
            },
        },
    },
]


def default_state_dir() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "opera-cli"
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "opera-cli"


def state_path(state_dir: Path) -> Path:
    return state_dir / "state.json"


def load_state(state_dir: Path) -> dict:
    path = state_path(state_dir)
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    state = {
        "device_key_hex": os.urandom(32).hex(),
        "hub": None,
        "scopes": [],
        "profile_id": None,
        "profile_key": None,
    }
    save_state(state_dir, state)
    return state


def save_state(state_dir: Path, state: dict) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_path(state_dir)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    tmp.replace(path)


def make_client(state: dict) -> HubClient:
    client = HubClient(bytes.fromhex(state["device_key_hex"]))
    if state.get("profile_id") and state.get("profile_key"):
        client.set_profile(state["profile_id"], state["profile_key"])
    return client


def require_hub(state: dict) -> PairedHub:
    hub = state.get("hub")
    if not hub:
        sys.exit(
            f"{YELLOW}Not paired yet.{RESET} Run:\n"
            "  python sdk/python/examples/opera_cli.py auth\n"
            "  python sdk/python/examples/opera_cli.py pair <code>"
        )
    return PairedHub(id=hub["id"], name=hub["name"], relays=list(hub.get("relays", [])))


def resolve_workspace_path(rel: str) -> Path:
    root = Path.cwd().resolve()
    target = (root / (rel or ".")).resolve()
    if target != root and root not in target.parents:
        raise ValueError(f"path escapes workspace: {rel}")
    return target


def print_diff(rel_path: str, old: str, new: str) -> None:
    lines = difflib.unified_diff(
        old.splitlines(),
        new.splitlines(),
        fromfile=f"a/{rel_path}",
        tofile=f"b/{rel_path}",
        lineterm="",
    )
    for line in lines:
        if line.startswith("+") and not line.startswith("+++"):
            print(f"{GREEN}{line}{RESET}")
        elif line.startswith("-") and not line.startswith("---"):
            print(f"{RED}{line}{RESET}")
        elif line.startswith("@@"):
            print(f"{CYAN}{line}{RESET}")
        else:
            print(f"{DIM}{line}{RESET}")


def confirm_action(prompt: str) -> bool:
    try:
        answer = input(f"{YELLOW}{prompt} [y/N]: {RESET}").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer in {"y", "yes"}


def execute_tool(name: str, args: dict) -> str:
    if name == "list_files":
        rel = str(args.get("path") or ".")
        summary = rel
        print(f"{DIM}● list_files({summary}){RESET}")
        try:
            target = resolve_workspace_path(rel)
            if not target.is_dir():
                return f"error: not a directory: {rel}"
            entries: list[str] = []
            for root, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                base = Path(root)
                for fname in sorted(files):
                    entries.append(str((base / fname).relative_to(Path.cwd().resolve())))
                    if len(entries) >= 150:
                        entries.append("... (truncated)")
                        return "\n".join(entries)
            return "\n".join(entries) if entries else "(empty)"
        except Exception as exc:
            return f"error: {exc}"

    if name == "read_file":
        rel = str(args.get("path") or "")
        print(f"{DIM}● read_file({rel}){RESET}")
        try:
            target = resolve_workspace_path(rel)
            if not target.is_file():
                return f"error: file not found: {rel}"
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
            start = max(1, int(args.get("start_line") or 1))
            end = min(len(lines), int(args.get("end_line") or (start + MAX_READ_LINES - 1)))
            if end - start + 1 > MAX_READ_LINES:
                end = start + MAX_READ_LINES - 1
            numbered = [f"{i}: {lines[i - 1]}" for i in range(start, end + 1)]
            return "\n".join(numbered) or "(empty)"
        except Exception as exc:
            return f"error: {exc}"

    if name == "edit_file":
        rel = str(args.get("path") or "")
        old_text = str(args.get("old_text") or "")
        new_text = str(args.get("new_text") or "")
        print(f"{DIM}● edit_file({rel}){RESET}")
        try:
            target = resolve_workspace_path(rel)
            if not target.is_file():
                return f"error: file not found: {rel}"
            content = target.read_text(encoding="utf-8")
            count = content.count(old_text)
            if count == 0:
                return "error: old_text not found in file"
            if count > 1:
                return f"error: old_text matched {count} times; provide more context"
            updated = content.replace(old_text, new_text, 1)
            print_diff(rel, content, updated)
            if not confirm_action("Apply edit?"):
                return "denied by user"
            target.write_text(updated, encoding="utf-8")
            return f"updated {rel}"
        except Exception as exc:
            return f"error: {exc}"

    if name == "run_shell":
        command = str(args.get("command") or "")
        print(f"{DIM}● run_shell({command}){RESET}")
        if not command.strip():
            return "error: empty command"
        if not confirm_action("Run command?"):
            return "denied by user"
        try:
            proc = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=30,
                cwd=str(Path.cwd()),
            )
            out = (proc.stdout + proc.stderr)[:MAX_SHELL_BYTES]
            return f"exit={proc.returncode}\n{out}".strip()
        except subprocess.TimeoutExpired:
            return "error: command timed out after 30s"
        except Exception as exc:
            return f"error: {exc}"

    return f"error: unknown tool {name}"


def proxy_url(port: int, token: str, provider_id: str, path: str) -> str:
    return f"http://127.0.0.1:{port}/{token}/{provider_id}{path}"


def fetch_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def pick_default_model(port: int, token: str, provider_id: str, kind: str) -> str:
    if kind == "ollama":
        data = fetch_json(proxy_url(port, token, provider_id, "/api/tags"))
        models = data.get("models") or []
        if not models:
            sys.exit(f"No models found on {provider_id}. Pass --model.")
        return models[0]["name"]
    for path in ("/models", "/v1/models"):
        try:
            data = fetch_json(proxy_url(port, token, provider_id, path))
            items = data.get("data") or []
            if items:
                return items[0]["id"]
        except urllib.error.HTTPError:
            continue
    sys.exit(f"Could not detect a model on {provider_id}. Pass --model.")


class Spinner:
    def __init__(self, label: str = "Thinking") -> None:
        self._label = label
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._started = time.monotonic()
        self._active = False
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._active:
            return
        self._active = True
        self._started = time.monotonic()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def set_label(self, label: str) -> None:
        with self._lock:
            self._label = label

    def elapsed(self) -> float:
        return time.monotonic() - self._started

    def stop(self) -> float:
        elapsed = self.elapsed()
        if not self._active:
            return elapsed
        self._active = False
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1)
            self._thread = None
        sys.stdout.write("\r\x1b[2K")
        sys.stdout.flush()
        return elapsed

    def _run(self) -> None:
        idx = 0
        while not self._stop.is_set():
            frame = SPINNER_FRAMES[idx % len(SPINNER_FRAMES)]
            with self._lock:
                label = self._label
            elapsed = time.monotonic() - self._started
            sys.stdout.write(f"\r\x1b[2K{DIM}{frame} {label} ({elapsed:.1f}s){RESET}")
            sys.stdout.flush()
            idx += 1
            self._stop.wait(0.08)


class ThinkSplitter:
    #buffers partial <think> and </think> tags across chunks
    def __init__(self) -> None:
        self.in_think = False
        self.buf = ""

    def feed(self, chunk: str) -> tuple[str, str]:
        self.buf += chunk
        visible: list[str] = []
        thinking: list[str] = []
        while self.buf:
            tag = "</think>" if self.in_think else "<think>"
            pos = self.buf.find(tag)
            if pos != -1:
                segment = self.buf[:pos]
                (thinking if self.in_think else visible).append(segment)
                self.buf = self.buf[pos + len(tag) :]
                self.in_think = not self.in_think
                continue
            keep = len(tag) - 1
            if len(self.buf) > keep:
                segment = self.buf[:-keep]
                (thinking if self.in_think else visible).append(segment)
                self.buf = self.buf[-keep:]
            break
        return "".join(visible), "".join(thinking)

    def flush(self) -> tuple[str, str]:
        rest = self.buf
        self.buf = ""
        if self.in_think:
            return "", rest
        return rest, ""


def stream_turn(
    port: int,
    token: str,
    provider_id: str,
    kind: str,
    model: str,
    messages: list[dict],
    use_tools: bool,
    effort: str,
    send_effort: bool = True,
) -> tuple[str, list[dict]]:
    if kind == "ollama":
        url = proxy_url(port, token, provider_id, "/api/chat")
        body: dict = {"model": model, "messages": messages, "stream": True}
        if send_effort:
            body["think"] = effort != "off"
    else:
        url = proxy_url(port, token, provider_id, "/chat/completions")
        body = {"model": model, "messages": messages, "stream": True}
        if send_effort:
            if effort == "off":
                body["reasoning_effort"] = "none"
                body["chat_template_kwargs"] = {"enable_thinking": False}
            else:
                body["reasoning_effort"] = effort
                body["chat_template_kwargs"] = {"enable_thinking": True}
    if use_tools:
        body["tools"] = TOOLS_SCHEMA

    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    text_parts: list[str] = []
    tool_calls_by_idx: dict[int, dict] = {}
    splitter = ThinkSplitter()
    spinner = Spinner("Thinking...")
    think_chars = 0
    think_start: float | None = None
    answer_started = False

    def emit_thinking(chunk: str) -> None:
        nonlocal think_chars, think_start
        if not chunk:
            return
        if think_start is None:
            think_start = time.monotonic()
        think_chars += len(chunk)
        if not answer_started:
            spinner.set_label(f"Thinking... ({think_chars} chars)")

    def emit_visible(chunk: str) -> None:
        nonlocal answer_started
        if not chunk:
            return
        if not answer_started:
            elapsed = spinner.stop()
            if think_chars > 0:
                thought_s = (time.monotonic() - think_start) if think_start else elapsed
                print(f"{DIM}✦ Thought for {thought_s:.1f}s{RESET}")
            answer_started = True
        print(chunk, end="", flush=True)
        text_parts.append(chunk)

    spinner.start()
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                if kind == "ollama":
                    payload = json.loads(line)
                    msg = payload.get("message") or {}
                    emit_thinking(msg.get("thinking") or "")
                    vis, thk = splitter.feed(msg.get("content") or "")
                    emit_thinking(thk)
                    emit_visible(vis)
                    for idx, tc in enumerate(msg.get("tool_calls") or []):
                        fn = tc.get("function") or {}
                        tool_calls_by_idx[idx] = {
                            "id": tc.get("id") or f"call_{idx}",
                            "name": fn.get("name", ""),
                            "arguments": fn.get("arguments") or {},
                        }
                    if payload.get("done"):
                        break
                else:
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        break
                    payload = json.loads(data)
                    choices = payload.get("choices") or []
                    if not choices:
                        continue
                    delta_obj = choices[0].get("delta") or {}
                    emit_thinking(
                        delta_obj.get("reasoning_content") or delta_obj.get("reasoning") or ""
                    )
                    vis, thk = splitter.feed(delta_obj.get("content") or "")
                    emit_thinking(thk)
                    emit_visible(vis)
                    for tc in delta_obj.get("tool_calls") or []:
                        idx = int(tc.get("index", 0))
                        entry = tool_calls_by_idx.setdefault(
                            idx, {"id": "", "name": "", "arguments_str": ""}
                        )
                        if tc.get("id"):
                            entry["id"] = tc["id"]
                        fn = tc.get("function") or {}
                        if fn.get("name"):
                            entry["name"] += fn["name"]
                        if fn.get("arguments"):
                            entry["arguments_str"] += fn["arguments"]
    finally:
        if not answer_started:
            elapsed = spinner.stop()
            if think_chars > 0:
                thought_s = (time.monotonic() - think_start) if think_start else elapsed
                print(f"{DIM}✦ Thought for {thought_s:.1f}s{RESET}")

    vis, thk = splitter.flush()
    if thk:
        think_chars += len(thk)
    if vis:
        if not answer_started:
            answer_started = True
        print(vis, end="", flush=True)
        text_parts.append(vis)

    if text_parts:
        print()
    parsed_calls: list[dict] = []
    for idx in sorted(tool_calls_by_idx):
        entry = tool_calls_by_idx[idx]
        if "arguments_str" in entry:
            raw_args = entry["arguments_str"].strip() or "{}"
            try:
                args = json.loads(raw_args)
            except json.JSONDecodeError:
                args = {}
        else:
            args = entry["arguments"] if isinstance(entry["arguments"], dict) else {}
        parsed_calls.append(
            {
                "id": entry["id"] or f"call_{idx}",
                "name": entry["name"],
                "arguments": args,
            }
        )
    return "".join(text_parts), parsed_calls


def print_banner(
    hub_name: str,
    direct: bool,
    provider: str,
    model: str,
    scopes: list[str],
    tools_on: bool,
    effort: str,
) -> None:
    link = "direct" if direct else "relayed"
    tools_label = "on" if tools_on else "off"
    width = 64
    line = "─" * width
    print(f"{RED}{BOLD}┌{line}┐{RESET}")
    print(f"{RED}{BOLD}│{RESET} {BOLD}Opera CLI · Maestro{RESET}{' ' * (width - 20)}{RED}{BOLD}│{RESET}")
    print(f"{RED}{BOLD}├{line}┤{RESET}")
    rows = [
        f" hub: {hub_name} ({link})",
        f" model: {provider} / {model}",
        f" tools: {tools_label}  ·  effort: {effort}",
        f" scopes: {', '.join(scopes) or '(unknown)'}",
        f" cwd: {Path.cwd()}",
    ]
    for row in rows:
        clipped = row[: width - 1]
        print(f"{RED}│{RESET}{DIM}{clipped:<{width}}{RESET}{RED}│{RESET}")
    print(f"{RED}{BOLD}└{line}┘{RESET}")
    print(f"{DIM}Type /help for slash commands, /exit to quit.{RESET}\n")


async def run_agent_turn(
    port: int,
    token: str,
    provider_id: str,
    kind: str,
    model: str,
    messages: list[dict],
    tools_enabled: bool,
    effort: str,
    send_effort: bool,
) -> tuple[bool, bool]:
    for _ in range(MAX_TOOL_TURNS):
        try:
            text, calls = await asyncio.to_thread(
                stream_turn,
                port,
                token,
                provider_id,
                kind,
                model,
                messages,
                tools_enabled,
                effort,
                send_effort,
            )
        except urllib.error.HTTPError as exc:
            if exc.code == 400 and send_effort:
                print(f"{DIM}(model rejected reasoning params; disabling effort params){RESET}")
                send_effort = False
                try:
                    text, calls = await asyncio.to_thread(
                        stream_turn,
                        port,
                        token,
                        provider_id,
                        kind,
                        model,
                        messages,
                        tools_enabled,
                        effort,
                        False,
                    )
                except urllib.error.HTTPError as exc2:
                    if exc2.code == 400 and tools_enabled:
                        print(f"{DIM}(model rejected tools schema; disabling tools for this session){RESET}")
                        tools_enabled = False
                        text, calls = await asyncio.to_thread(
                            stream_turn,
                            port,
                            token,
                            provider_id,
                            kind,
                            model,
                            messages,
                            False,
                            effort,
                            False,
                        )
                    else:
                        print(f"{RED}HTTP {exc2.code}: {exc2.reason}{RESET}")
                        return tools_enabled, send_effort
            elif exc.code == 400 and tools_enabled:
                print(f"{DIM}(model rejected tools schema; disabling tools for this session){RESET}")
                tools_enabled = False
                text, calls = await asyncio.to_thread(
                    stream_turn,
                    port,
                    token,
                    provider_id,
                    kind,
                    model,
                    messages,
                    False,
                    effort,
                    send_effort,
                )
            else:
                print(f"{RED}HTTP {exc.code}: {exc.reason}{RESET}")
                return tools_enabled, send_effort

        if not calls:
            messages.append({"role": "assistant", "content": text})
            return tools_enabled, send_effort

        if kind == "ollama":
            messages.append(
                {
                    "role": "assistant",
                    "content": text,
                    "tool_calls": [
                        {"function": {"name": c["name"], "arguments": c["arguments"]}}
                        for c in calls
                    ],
                }
            )
        else:
            messages.append(
                {
                    "role": "assistant",
                    "content": text or None,
                    "tool_calls": [
                        {
                            "id": c["id"],
                            "type": "function",
                            "function": {
                                "name": c["name"],
                                "arguments": json.dumps(c["arguments"]),
                            },
                        }
                        for c in calls
                    ],
                }
            )

        for call in calls:
            output = await asyncio.to_thread(execute_tool, call["name"], call["arguments"])
            if kind == "ollama":
                messages.append({"role": "tool", "content": output})
            else:
                messages.append(
                    {"role": "tool", "tool_call_id": call["id"], "content": output}
                )
    print(f"{YELLOW}(stopped after {MAX_TOOL_TURNS} tool turns){RESET}")
    return tools_enabled, send_effort


async def cmd_pair(args: argparse.Namespace, state_dir: Path, state: dict) -> None:
    client = make_client(state)
    scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
    app_id = APP_ID if "app" in scopes else None
    target = args.target.strip()
    if target.startswith("opera://"):
        result = await client.pair_v2(
            link=target,
            device_name=args.name,
            kind="client",
            machine=None,
            app_id=app_id,
            scopes=scopes,
            icon=None,
        )
    else:
        result = await client.pair_v2_with_code(
            code=target,
            device_name=args.name,
            kind="client",
            machine=None,
            app_id=app_id,
            scopes=scopes,
            icon=None,
        )
    state["hub"] = {
        "id": result.hub.id,
        "name": result.hub.name,
        "relays": list(result.hub.relays),
    }
    state["scopes"] = list(result.scopes)
    state["profile_id"] = None
    state["profile_key"] = None
    save_state(state_dir, state)
    print(f"{GREEN}Paired with {result.hub.name}{RESET} ({result.hub.id[:10]})")
    print(f"Granted scopes: {', '.join(result.scopes) or '(none)'}")
    print(f"Device id (to bind to a profile): {client.device_id()}")


async def cmd_auth(args: argparse.Namespace, state_dir: Path, state: dict) -> None:
    client = make_client(state)
    scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
    app_id = APP_ID if "app" in scopes else None
    parsed = urllib.parse.urlparse(args.url)
    opera_origin = f"{parsed.scheme}://{parsed.netloc}"
    allowed_origins = {opera_origin}
    if opera_origin in {"https://chat.maestroai.company", "https://beta.chat.maestroai.company"}:
        allowed_origins.update({"https://chat.maestroai.company", "https://beta.chat.maestroai.company"})
    nonce = secrets.token_urlsafe(16)
    done = threading.Event()
    result_box: dict = {}

    class Handler(BaseHTTPRequestHandler):
        def _cors(self) -> None:
            #pin cors to allowed opera origins
            req_origin = self.headers.get("Origin")
            allow_origin = req_origin if req_origin in allowed_origins else opera_origin
            self.send_header("Access-Control-Allow-Origin", allow_origin)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
            #allow pna requests from https origin
            self.send_header("Access-Control-Allow-Private-Network", "true")

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self._cors()
            self.end_headers()

        def do_POST(self) -> None:
            if self.path != "/callback":
                self.send_response(404)
                self._cors()
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError:
                self.send_response(400)
                self._cors()
                self.end_headers()
                return
            if data.get("state") == nonce:
                result_box["data"] = data
                done.set()
            self.send_response(200)
            self._cors()
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    payload = {
        "name": args.name,
        "kind": "client",
        "appId": app_id,
        "scopes": scopes,
        "deviceId": client.device_id(),
        "port": port,
        "state": nonce,
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii").rstrip("=")
    base_url = args.url.rstrip("/")
    url = f"{base_url}/authorize#{encoded}"
    print(f"Opening browser to authorize {args.name}...")
    print(f"{DIM}{url}{RESET}")
    webbrowser.open(url)

    try:
        if not await asyncio.to_thread(done.wait, 180):
            sys.exit("Timed out waiting for authorization in browser.")
    finally:
        server.shutdown()
        server.server_close()

    data = result_box.get("data") or {}
    if not data.get("ok"):
        sys.exit(f"Authorization refused: {data.get('error', 'unknown')}")

    profile = data.get("profile") or {}
    profile_id = profile.get("id")
    profile_key = profile.get("key")
    key_scope = profile.get("keyScope")
    profile_name = profile.get("name") or profile_id

    if not profile_key:
        profile_status = "bound, no E2E key"
    elif key_scope == "app":
        profile_status = "app-isolated key"
    else:
        profile_status = "unlocked"

    mode = data.get("mode")
    if mode == "authorized":
        hub = data["hub"]
        granted = list(data.get("scopes") or [])
        state["hub"] = {
            "id": hub["id"],
            "name": hub["name"],
            "relays": list(hub.get("relays", [])),
        }
        state["scopes"] = granted
        state["profile_id"] = profile_id
        state["profile_key"] = profile_key
        state["profile_key_scope"] = key_scope
        save_state(state_dir, state)
        print(f"{GREEN}Authorized on {hub['name']}{RESET} ({hub['id'][:10]})")
        print(f"Granted scopes: {', '.join(granted) or '(none)'}")
        if profile_id:
            print(f"Profile: {profile_name} ({profile_status})")
        return

    if mode == "invite":
        link = data["link"]
        print("Hub returned one-time invite link, completing pair/1...")
        hub = await client.pair(
            link=link,
            device_name=args.name,
            kind="client",
            machine=None,
        )
        default_client_scopes = ["providers", "app"]
        state["hub"] = {
            "id": hub.id,
            "name": hub.name,
            "relays": list(hub.relays),
        }
        state["scopes"] = default_client_scopes
        state["profile_id"] = profile_id
        state["profile_key"] = profile_key
        state["profile_key_scope"] = key_scope
        save_state(state_dir, state)
        print(f"{GREEN}Paired with {hub.name}{RESET} ({hub.id[:10]})")
        print(f"Granted scopes: {', '.join(default_client_scopes)}")
        if profile_id:
            print(f"Profile: {profile_name} ({profile_status})")
        return

    sys.exit(f"Unexpected callback mode: {mode}")


async def cmd_login(_args: argparse.Namespace, state_dir: Path, state: dict) -> None:
    hub = require_hub(state)
    client = make_client(state)
    profiles = await client.profiles(hub)
    if not profiles:
        sys.exit("No profiles exist on this hub yet.")
    for idx, profile in enumerate(profiles):
        print(f"  [{idx}] {profile.name} ({profile.role})")
    choice = input("Profile index: ").strip()
    profile = profiles[int(choice)]
    password = getpass.getpass(f"Password for {profile.name}: ")
    unlocked = await client.unlock_profile(hub, profile.id, password)
    state["profile_id"] = unlocked.profile.id
    state["profile_key"] = unlocked.key
    save_state(state_dir, state)
    print(f"{GREEN}Unlocked profile {unlocked.profile.name}{RESET}")


async def cmd_status(_args: argparse.Namespace, _state_dir: Path, state: dict) -> None:
    hub = require_hub(state)
    client = make_client(state)
    status = await client.status(hub)
    link = "direct" if status.direct else "relayed"
    print(f"Hub: {BOLD}{status.name}{RESET} v{status.version} ({link})")
    print(f"Granted scopes: {', '.join(state.get('scopes') or []) or '(unknown)'}")
    print(f"Profile: {state.get('profile_id') or '(locked)'}")
    print(f"Protocols ({len(status.protocols)}): {', '.join(status.protocols)}")


async def cmd_providers(_args: argparse.Namespace, _state_dir: Path, state: dict) -> None:
    hub = require_hub(state)
    client = make_client(state)
    providers = await client.providers(hub)
    if not providers:
        print("No providers available for this device's scopes.")
        return
    for p in providers:
        print(f"  {CYAN}{p.id}{RESET}  ({p.kind})  {p.name}")


async def cmd_chat(args: argparse.Namespace, state_dir: Path, state: dict) -> None:
    hub = require_hub(state)
    client = make_client(state)
    status = await client.status(hub)
    providers = await client.providers(hub)
    llm_providers = [p for p in providers if p.kind != "mcp"]
    if not llm_providers:
        sys.exit("No LLM providers available (check 'providers' scope and hub settings).")
    if args.provider:
        selected = next((p for p in llm_providers if p.id == args.provider), None)
        if not selected:
            sys.exit(f"Provider '{args.provider}' not found.")
    else:
        selected = llm_providers[0]

    proxy = await client.start_proxy(hub)
    model = args.model or await asyncio.to_thread(
        pick_default_model, proxy.port, proxy.token, selected.id, selected.kind
    )
    tools_enabled = not args.no_tools
    effort = args.effort
    send_effort = True
    messages: list[dict] = [{"role": "system", "content": SYSTEM_PROMPT}]

    if args.prompt:
        messages.append({"role": "user", "content": " ".join(args.prompt)})
        await run_agent_turn(
            proxy.port,
            proxy.token,
            selected.id,
            selected.kind,
            model,
            messages,
            tools_enabled,
            effort,
            send_effort,
        )
        return

    print_banner(
        status.name,
        status.direct,
        selected.id,
        model,
        state.get("scopes") or [],
        tools_enabled,
        effort,
    )
    while True:
        try:
            prompt = input(f"{CYAN}{BOLD}› {RESET}").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not prompt:
            continue
        if prompt.startswith("/"):
            parts = prompt.split(maxsplit=1)
            slash = parts[0].lower()
            arg = parts[1].strip() if len(parts) > 1 else ""
            if slash in {"/exit", "/quit"}:
                break
            if slash == "/help":
                print(
                    f"{DIM}/help      Show this list\n"
                    "/effort    Set reasoning effort (off|low|medium|high)\n"
                    "/model     Switch model (/model <name>)\n"
                    "/provider  Switch provider (/provider <id>)\n"
                    "/tools     Toggle workspace tools\n"
                    "/clear     Clear conversation history\n"
                    "/status    Show hub status\n"
                    f"/exit      Quit{RESET}"
                )
            elif slash == "/effort":
                if not arg:
                    print(f"{DIM}Effort: {effort} (options: {', '.join(EFFORT_LEVELS)}){RESET}")
                elif arg.lower() not in EFFORT_LEVELS:
                    print(f"{YELLOW}Invalid effort '{arg}'. Use: {', '.join(EFFORT_LEVELS)}{RESET}")
                else:
                    effort = arg.lower()
                    send_effort = True
                    print(f"{DIM}Effort: {effort}{RESET}")
            elif slash == "/clear":
                messages = [{"role": "system", "content": SYSTEM_PROMPT}]
                print(f"{DIM}History cleared.{RESET}")
            elif slash == "/tools":
                tools_enabled = not tools_enabled
                print(f"{DIM}Tools: {'on' if tools_enabled else 'off'}{RESET}")
            elif slash == "/model":
                if arg:
                    model = arg
                    print(f"{DIM}Model: {model}{RESET}")
                else:
                    print(f"{DIM}Current model: {model}{RESET}")
            elif slash == "/provider":
                if not arg:
                    for p in llm_providers:
                        print(f"  {CYAN}{p.id}{RESET}  ({p.kind})  {p.name}")
                else:
                    match = next((p for p in llm_providers if p.id == arg), None)
                    if not match:
                        print(f"{RED}Unknown provider: {arg}{RESET}")
                    else:
                        selected = match
                        model = await asyncio.to_thread(
                            pick_default_model, proxy.port, proxy.token, selected.id, selected.kind
                        )
                        print(f"{DIM}Provider: {selected.id} / {model}{RESET}")
            elif slash == "/status":
                await cmd_status(args, state_dir, state)
            else:
                print(f"{YELLOW}Unknown command: {slash} (try /help){RESET}")
            continue

        messages.append({"role": "user", "content": prompt})
        tools_enabled, send_effort = await run_agent_turn(
            proxy.port,
            proxy.token,
            selected.id,
            selected.kind,
            model,
            messages,
            tools_enabled,
            effort,
            send_effort,
        )
        print()


async def cmd_note(args: argparse.Namespace, _state_dir: Path, state: dict) -> None:
    hub = require_hub(state)
    client = make_client(state)
    text = " ".join(args.text).strip()
    if not text:
        sys.exit("Note text cannot be empty.")
    record = SyncRecord(
        id=str(uuid.uuid4()),
        updated_at=int(time.time() * 1000),
        deleted=False,
        payload=json.dumps({"text": text}),
    )
    await client.push(hub, NOTES_COLLECTION, [record])
    print(f"{GREEN}Saved encrypted note{RESET} {record.id[:8]} to {NOTES_COLLECTION}")


async def cmd_notes(_args: argparse.Namespace, _state_dir: Path, state: dict) -> None:
    hub = require_hub(state)
    client = make_client(state)
    page = await client.pull(hub, NOTES_COLLECTION, 0)
    if not page.records:
        print(f"No notes in {NOTES_COLLECTION}.")
        return
    for record in page.records:
        if record.deleted or not record.payload:
            continue
        text = json.loads(record.payload).get("text", record.payload)
        print(f"  [{record.id[:8]}] {text}")


async def cmd_unpair(_args: argparse.Namespace, state_dir: Path, state: dict) -> None:
    hub = require_hub(state)
    client = make_client(state)
    await client.unpair(hub)
    state["hub"] = None
    state["scopes"] = []
    state["profile_id"] = None
    state["profile_key"] = None
    save_state(state_dir, state)
    print("Unpaired.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="opera_cli.py",
        description="Opera CLI - lightweight Maestro coding assistant for Sampler Hub.",
    )
    parser.add_argument("--dir", type=Path, default=None, help="Custom state directory")
    parser.add_argument("--provider", help="Provider id (for default chat REPL)")
    parser.add_argument("--model", help="Model name (for default chat REPL)")
    parser.add_argument("--no-tools", action="store_true", help="Disable workspace coding tools")
    parser.add_argument("--effort", choices=EFFORT_LEVELS, default="medium", help="Reasoning effort level")
    sub = parser.add_subparsers(dest="command")

    p_pair = sub.add_parser("pair", help="Pair with a hub using pair/2")
    p_pair.add_argument("target", help="Pairing code (XXXX-XXXX) or opera://hub/pair link")
    p_pair.add_argument("--scopes", default=DEFAULT_SCOPES, help=f"Comma-separated scopes (default: {DEFAULT_SCOPES})")
    p_pair.add_argument("--name", default="Opera CLI", help="Device name shown in Opera")
    p_pair.set_defaults(func=cmd_pair)

    p_auth = sub.add_parser("auth", help="Authorize in the browser (OAuth-style /authorize flow)")
    p_auth.add_argument("--url", default="https://chat.maestroai.company", help="Opera web instance URL")
    p_auth.add_argument("--scopes", default=DEFAULT_SCOPES, help=f"Comma-separated scopes (default: {DEFAULT_SCOPES})")
    p_auth.add_argument("--name", default="Opera CLI", help="Device name shown in Opera")
    p_auth.set_defaults(func=cmd_auth)

    p_login = sub.add_parser("login", help="Unlock a hub profile")
    p_login.set_defaults(func=cmd_login)

    p_status = sub.add_parser("status", help="Show hub info, scopes, and protocols")
    p_status.set_defaults(func=cmd_status)

    p_providers = sub.add_parser("providers", help="List available LLM and MCP providers")
    p_providers.set_defaults(func=cmd_providers)

    p_chat = sub.add_parser("chat", help="Coding assistant REPL (or one-shot prompt)")
    p_chat.add_argument("--provider", help="Provider id (default: first LLM provider)")
    p_chat.add_argument("--model", help="Model name (auto-detected if omitted)")
    p_chat.add_argument("--no-tools", action="store_true", help="Disable workspace coding tools")
    p_chat.add_argument("--effort", choices=EFFORT_LEVELS, default="medium", help="Reasoning effort level")
    p_chat.add_argument("prompt", nargs="*", help="Prompt text (omit for interactive mode)")
    p_chat.set_defaults(func=cmd_chat)

    p_note = sub.add_parser("note", help="Push an encrypted note to the isolated app collection")
    p_note.add_argument("text", nargs="+", help="Note text")
    p_note.set_defaults(func=cmd_note)

    p_notes = sub.add_parser("notes", help="List encrypted notes from the isolated app collection")
    p_notes.set_defaults(func=cmd_notes)

    p_unpair = sub.add_parser("unpair", help="Unpair from the hub")
    p_unpair.set_defaults(func=cmd_unpair)
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    state_dir = args.dir or default_state_dir()
    state = load_state(state_dir)
    if args.command is None:
        args.prompt = []
        asyncio.run(cmd_chat(args, state_dir, state))
    else:
        asyncio.run(args.func(args, state_dir, state))


if __name__ == "__main__":
    main()
