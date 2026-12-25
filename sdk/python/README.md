# sampler-client

Python client SDK for [Sampler Hub](https://maestroai.company/docs/developers/quickstart), generated via UniFFI.

## Build

Requires a Rust toolchain:

```bash
python build.py --release
pip install -e .
```

## Usage

- Minimal pairing example: [examples/quickstart.py](examples/quickstart.py)
- Full Opera CLI test app (`pair/2`, `login`, `status`, `providers`, streaming `chat`, encrypted `note`/`notes` in `app:ai.maestro.opera-cli:notes`):

```bash
python examples/opera_cli.py pair ABCD-EFGH
python examples/opera_cli.py login
python examples/opera_cli.py status
python examples/opera_cli.py providers
python examples/opera_cli.py chat "Bonjour"
python examples/opera_cli.py note "Ma note E2E"
python examples/opera_cli.py notes
```
