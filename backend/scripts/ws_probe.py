import asyncio
import os
import websockets

BASE = os.getenv("SMOKE_WS_URL", "ws://127.0.0.1:8888")

async def main():
    uri = f"{BASE}/ws/monitor?token="
    async with websockets.connect(uri) as ws:
        msg = await ws.recv()
        print(msg[:200])

if __name__ == "__main__":
    asyncio.get_event_loop().run_until_complete(main())
