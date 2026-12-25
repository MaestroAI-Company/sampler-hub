# sampler-client

Python client SDK for [Sampler Hub](https://maestroai.company/docs/developers/quickstart), generated via UniFFI.

## Build

Requires a Rust toolchain:

```bash
python build.py --release
pip install -e .
```

## Usage

- Reusable client and browser authorization helper: `from sampler_client import HubClient, authorize`
- Minimal pairing example: [examples/quickstart.py](examples/quickstart.py)
- Full Opera CLI coding assistant (`auth`, `pair/2`, `login`, `status`, `providers`, tool-calling coding REPL with slash commands, encrypted `note`/`notes` in `app:ai.maestro.opera-cli:notes`):

```bash
python examples/opera_cli.py auth
python examples/opera_cli.py pair ABCD-EFGH
python examples/opera_cli.py
python examples/opera_cli.py chat "Explain this repo"
python examples/opera_cli.py note "Ma note E2E"
python examples/opera_cli.py notes
```
