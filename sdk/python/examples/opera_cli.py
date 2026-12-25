"""Opera CLI test client built on the Sampler Python SDK."""

import argparse
import asyncio
import getpass
import json
import os
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request
import uuid

APP_ID = "ai.maestro.opera-cli"
NOTES_COLLECTION = f"app:{APP_ID}:notes"
DEFAULT_SCOPES = "providers,app,mcp_use"

#allow running directly without pip install
SDK_SRC = Path(__file__).resolve().parent.parent / "src"
if SDK_SRC.is_dir() and str(SDK_SRC) not in sys.path:
    sys.path.insert(0, str(SDK_SRC))

try:
    from sampler_client import HubClient, PairedHub, SyncRecord
except ImportError as exc:
    sys.exit(f"sampler_client not built ({exc}). Run: python sdk/python/build.py")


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
    tmp.replace(path)


def make_client(state: dict) -> HubClient:
    client = HubClient(bytes.fromhex(state["device_key_hex"]))
    if state.get("profile_id") and state.get("profile_key"):
        client.set_profile(state["profile_id"], state["profile_key"])
    return client


def require_hub(state: dict) -> PairedHub:
    hub = state.get("hub")
    if not hub:
        sys.exit("Not paired yet. Run: python sdk/python/examples/opera_cli.py pair <code>")
    return PairedHub(id=hub["id"], name=hub["name"], relays=list(hub.get("relays", [])))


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
    for path in ("/v1/models", "/models"):
        try:
            data = fetch_json(proxy_url(port, token, provider_id, path))
            items = data.get("data") or []
            if items:
                return items[0]["id"]
        except urllib.error.HTTPError:
            continue
    sys.exit(f"Could not detect a model on {provider_id}. Pass --model.")


def stream_chat(
    port: int,
    token: str,
    provider_id: str,
    kind: str,
    model: str,
    messages: list[dict],
) -> str:
    if kind == "ollama":
        url = proxy_url(port, token, provider_id, "/api/chat")
        body = {"model": model, "messages": messages, "stream": True}
    else:
        url = proxy_url(port, token, provider_id, "/v1/chat/completions")
        body = {"model": model, "messages": messages, "stream": True}
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    chunks: list[str] = []
    with urllib.request.urlopen(req, timeout=120) as resp:
        for raw_line in resp:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            if kind == "ollama":
                payload = json.loads(line)
                delta = (payload.get("message") or {}).get("content") or ""
                if delta:
                    print(delta, end="", flush=True)
                    chunks.append(delta)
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
                if choices:
                    delta = (choices[0].get("delta") or {}).get("content") or ""
                    if delta:
                        print(delta, end="", flush=True)
                        chunks.append(delta)
    print()
    return "".join(chunks)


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
        )
    else:
        result = await client.pair_v2_with_code(
            code=target,
            device_name=args.name,
            kind="client",
            machine=None,
            app_id=app_id,
            scopes=scopes,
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
    print(f"Paired with {result.hub.name} ({result.hub.id[:10]})")
    print(f"Granted scopes: {', '.join(result.scopes) or '(none)'}")
    print(f"Device id (to bind to a profile): {client.device_id()}")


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
    print(f"Unlocked profile {unlocked.profile.name}")


async def cmd_status(_args: argparse.Namespace, _state_dir: Path, state: dict) -> None:
    hub = require_hub(state)
    client = make_client(state)
    status = await client.status(hub)
    link = "direct" if status.direct else "relayed"
    print(f"Hub: {status.name} v{status.version} ({link})")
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
        print(f"  {p.id}  ({p.kind})  {p.name}")


async def cmd_chat(args: argparse.Namespace, _state_dir: Path, state: dict) -> None:
    hub = require_hub(state)
    client = make_client(state)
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
    print(f"Using {selected.name} ({selected.id}) / {model}")

    messages: list[dict] = []
    if args.prompt:
        messages.append({"role": "user", "content": " ".join(args.prompt)})
        await asyncio.to_thread(
            stream_chat, proxy.port, proxy.token, selected.id, selected.kind, model, messages
        )
        return

    print("Interactive mode (Ctrl+C or 'exit' to quit)")
    while True:
        try:
            prompt = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not prompt or prompt.lower() in {"exit", "quit"}:
            if prompt.lower() in {"exit", "quit"}:
                break
            continue
        messages.append({"role": "user", "content": prompt})
        reply = await asyncio.to_thread(
            stream_chat, proxy.port, proxy.token, selected.id, selected.kind, model, messages
        )
        messages.append({"role": "assistant", "content": reply})


async def cmd_note(args: argparse.Namespace, _state_dir: Path, state: dict) -> None:
    hub = require_hub(state)
    client = make_client(state)
    text = " ".join(args.text).strip()
    if not text:
        sys.exit("Note text cannot be empty.")
    record = SyncRecord(
        id=str(uuid.uuid4()),
        updated_at=int(time.time()),
        deleted=False,
        payload=json.dumps({"text": text}),
    )
    await client.push(hub, NOTES_COLLECTION, [record])
    print(f"Saved encrypted note {record.id[:8]} to {NOTES_COLLECTION}")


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
        description="Opera CLI test client for Sampler Hub (pair/2, LLM chat, isolated app sync).",
    )
    parser.add_argument("--dir", type=Path, default=None, help="Custom state directory")
    sub = parser.add_subparsers(dest="command", required=True)

    p_pair = sub.add_parser("pair", help="Pair with a hub using pair/2")
    p_pair.add_argument("target", help="Pairing code (XXXX-XXXX) or opera://hub/pair link")
    p_pair.add_argument("--scopes", default=DEFAULT_SCOPES, help=f"Comma-separated scopes (default: {DEFAULT_SCOPES})")
    p_pair.add_argument("--name", default="Opera CLI", help="Device name shown in Opera")
    p_pair.set_defaults(func=cmd_pair)

    p_login = sub.add_parser("login", help="Unlock a hub profile")
    p_login.set_defaults(func=cmd_login)

    p_status = sub.add_parser("status", help="Show hub info, scopes, and protocols")
    p_status.set_defaults(func=cmd_status)

    p_providers = sub.add_parser("providers", help="List available LLM and MCP providers")
    p_providers.set_defaults(func=cmd_providers)

    p_chat = sub.add_parser("chat", help="Chat with a hub LLM (one-shot or REPL)")
    p_chat.add_argument("--provider", help="Provider id (default: first LLM provider)")
    p_chat.add_argument("--model", help="Model name (auto-detected if omitted)")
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
    asyncio.run(args.func(args, state_dir, state))


if __name__ == "__main__":
    main()
