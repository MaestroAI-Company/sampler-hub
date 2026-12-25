"""Pair with a Sampler Hub using pair/2 and print its supported protocols."""

import asyncio
import os

from sampler_client import HubClient


async def main() -> None:
    client = HubClient(os.urandom(32))
    code = input("Pairing code: ").strip()
    paired = await client.pair_v2_with_code(
        code=code,
        device_name="Python Example",
        kind="client",
        machine=None,
        app_id="com.example.python",
        scopes=["providers", "app"],
        icon=None,
    )
    print("Paired with:", paired.hub.name, "scopes:", paired.scopes)
    status = await client.status(paired.hub)
    print("Protocols:", status.protocols)


if __name__ == "__main__":
    asyncio.run(main())
