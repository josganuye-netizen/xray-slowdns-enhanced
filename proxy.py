import asyncio, os, re

PUBLIC_PORT = int(os.environ.get("PORT", 8080))
XRAY_HOST = "127.0.0.1"
WEB_UI_PORT = 8888
ROUTE_MAP = {"/vless": 10001, "/vmess": 10002, "/trojan": 10003}

def resolve_port(path):
    for p, port in ROUTE_MAP.items():
        if path.startswith(p): return port
    return None

async def pipe(r, w, strip=False):
    buf = b""
    try:
        while d := await r.read(8192):
            if strip:
                buf += d
                if buf.startswith(b"HTTP/"):
                    if b"\r\n\r\n" not in buf: continue
                    buf = buf.split(b"\r\n\r\n", 1)[1]
                strip = False; d = buf
                if not d: continue
            w.write(d); await w.drain()
    except Exception: pass
    finally:
        try: w.close()
        except Exception: pass

async def handle(cr, cw):
    try:
        while True:
            raw = await cr.readuntil(b"\r\n\r\n")
            lines = raw.decode("latin-1", "ignore").split("\r\n")
            if lines[0].startswith("HTTP/"): continue
            parts = lines[0].split(" ")
            method = parts[0] if parts else "GET"
            path = parts[1] if len(parts) > 1 else "/"
            t_port = resolve_port(path)
            if t_port:
                host = next((l for l in lines if l.lower().startswith("host:")), "Host: localhost")
                ws_h = [l for l in lines[1:] if l.lower().startswith("sec-websocket-")]
                if not any(h.lower().startswith("sec-websocket-key:") for h in ws_h):
                    ws_h.append("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==")
                if not any(h.lower().startswith("sec-websocket-version:") for h in ws_h):
                    ws_h.append("Sec-WebSocket-Version: 13")
                req = f"GET {path} HTTP/1.1\r\n{host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" + "\r\n".join(ws_h) + "\r\n\r\n"
                ur, uw = await asyncio.open_connection(XRAY_HOST, t_port)
                uw.write(req.encode("latin-1")); await uw.drain()
                cw.write(await ur.readuntil(b"\r\n\r\n")); await cw.drain()
                if cr._buffer:
                    cleaned = re.sub(rb"^HTTP/[^\r\n]*\r\n\r\n", b"", bytes(cr._buffer))
                    cr._buffer.clear()
                    if cleaned: uw.write(cleaned); await uw.drain()
                await asyncio.gather(pipe(cr, uw, True), pipe(ur, cw, False))
                return
            if any("mozilla" in l.lower() for l in lines if l.lower().startswith("user-agent:")) or path.startswith("/api/") or method == "POST":
                ur, uw = await asyncio.open_connection(XRAY_HOST, WEB_UI_PORT)
                uw.write(raw); await uw.drain()
                if cr._buffer:
                    uw.write(bytes(cr._buffer)); cr._buffer.clear(); await uw.drain()
                await asyncio.gather(pipe(cr, uw, False), pipe(ur, cw, False))
                return
            cw.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
            await cw.drain()
    except Exception:
        try: cw.close()
        except Exception: pass

async def main():
    srv = await asyncio.start_server(handle, "0.0.0.0", PUBLIC_PORT)
    async with srv: await srv.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())
