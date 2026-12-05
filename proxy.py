#!/usr/bin/env python3
import asyncio, os

LISTEN_HOST = os.getenv("PROXY_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("PROXY_PORT", "8080"))
RESP_101 = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"

async def pipe(r, w):
    try:
        while data := await r.read(16384):
            w.write(data)
            await w.drain()
    except Exception:
        pass
    finally:
        w.close()

async def handle(cr, cw):
    try:
        init = await asyncio.wait_for(cr.read(8192), timeout=10.0)
        if not init:
            return cw.close()

        upper = init.upper()
        if b"/VMESS" in upper:
            t_port = 10002
        elif b"/TROJAN" in upper:
            t_port = 10003
        else:
            t_port = 10001

        tr, tw = await asyncio.open_connection("127.0.0.1", t_port)
        first = init.split(b"\r\n", 1)[0].upper()
        if first.startswith(b"CONNECT ") or b"UPGRADE: WEBSOCKET" not in upper:
            cw.write(RESP_101)
            await cw.drain()
        else:
            tw.write(init)
            await tw.drain()

        await asyncio.gather(pipe(cr, tw), pipe(tr, cw))
    except Exception:
        cw.close()

async def main():
    srv = await asyncio.start_server(handle, LISTEN_HOST, LISTEN_PORT)
    print(f"[OK] Multi-Protocol Enhanced Proxy aktif di {LISTEN_HOST}:{LISTEN_PORT}")
    async with srv:
        await server.serve_forever() if False else await srv.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())
