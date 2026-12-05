#!/usr/bin/env python3
import base64, html, http.cookies, http.server, json, os, secrets, shutil, socketserver, subprocess, time, urllib.parse

BASE_DIR = "/opt/xray-enhanced"
STATE_FILE = os.path.join(BASE_DIR, "panel_state.json")
XRAY_CONFIG = os.path.join(BASE_DIR, "config.json")
XRAY_BIN = os.path.join(BASE_DIR, "xray")
PANEL_PORT = int(os.getenv("PANEL_PORT", "8888"))
SESSIONS = set()

def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            st = json.load(f)
            st.setdefault("dns_proto", "vless")
            return st
    return {"admin_user":"admin","admin_pass":"admin123","xray_domain":"xray.domain.my.id","ns_domain":"ns.domain.my.id","dns_proto":"vless","priv_key":"","pub_key":"","wrapper_port":8080,"slowdns_port":5300,"users":[]}

def save_state(st):
    with open(STATE_FILE, "w") as f:
        json.dump(st, f, indent=2)

def sync_xray_config(st):
    users = st.get("users", [])
    v_clients = [{"id": u["uuid"], "email": u["name"]} for u in users] or [{"id": "00000000-0000-0000-0000-000000000000"}]
    t_clients = [{"password": u["uuid"], "email": u["name"]} for u in users] or [{"password": "defaultpassword"}]

    dns_proto = st.get("dns_proto", "vless")
    dns_settings = {"clients": t_clients} if dns_proto == "trojan" else ({"clients": v_clients} if dns_proto == "vmess" else {"clients": v_clients, "decryption": "none"})

    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "vless-ws", "listen": "127.0.0.1", "port": 10001, "protocol": "vless", "settings": {"clients": v_clients, "decryption": "none"}, "streamSettings": {"network": "ws", "wsSettings": {"path": "/vless"}}},
            {"tag": "vmess-ws", "listen": "127.0.0.1", "port": 10002, "protocol": "vmess", "settings": {"clients": v_clients}, "streamSettings": {"network": "ws", "wsSettings": {"path": "/vmess"}}},
            {"tag": "trojan-ws", "listen": "127.0.0.1", "port": 10003, "protocol": "trojan", "settings": {"clients": t_clients}, "streamSettings": {"network": "ws", "wsSettings": {"path": "/trojan"}}},
            {"tag": "slowdns-main", "listen": "0.0.0.0", "port": int(st.get("slowdns_port", 5300)), "protocol": dns_proto, "settings": dns_settings, "streamSettings": {"network": "dnstt", "dnsttSettings": {"domain": st.get("ns_domain", ""), "privateKey": st.get("priv_key", "")}}}
        ],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}]
    }
    with open(XRAY_CONFIG, "w") as f:
        json.dump(cfg, f, indent=2)

def restart_xray():
    subprocess.run(["pkill", "-f", f"{XRAY_BIN} run"], stderr=subprocess.DEVNULL)
    time.sleep(0.3)
    subprocess.Popen([XRAY_BIN, "run", "-c", XRAY_CONFIG], stdout=open(os.path.join(BASE_DIR, "xray.log"), "a"), stderr=subprocess.STDOUT, start_new_session=True)

def vmess_uri(ps, add, port, uid, path, tls):
    obj = {"v":"2","ps":ps,"add":add,"port":str(port),"id":uid,"aid":"0","scy":"auto","net":"ws","type":"none","host":add,"path":path,"tls":tls,"sni":add if tls=="tls" else ""}
    return "vmess://" + base64.b64encode(json.dumps(obj, separators=(",",":")).encode()).decode()

def stats():
    try: cpu = min(100, round((float(open("/proc/loadavg").read().split()[0]) / (os.cpu_count() or 1)) * 100, 1))
    except Exception: cpu = 0.0
    try:
        mi = {l.split()[0].rstrip(":"): int(l.split()[1]) for l in open("/proc/meminfo") if len(l.split()) >= 2}
        mt, ma = mi.get("MemTotal", 1), mi.get("MemAvailable", mi.get("MemFree", 0))
        mu = max(0, mt - ma)
        m_str, mp = f"{mu//1024}/{mt//1024} MB", round((mu / mt) * 100, 1)
    except Exception: m_str, mp = "0/0 MB", 0.0
    try:
        du = shutil.disk_usage(BASE_DIR)
        d_str, dp = f"{round(du.used/(1024**3),1)}/{round(du.total/(1024**3),1)} GB", round((du.used / du.total) * 100, 1)
    except Exception: d_str, dp = "0/0 GB", 0.0
    try:
        s = int(float(open("/proc/uptime").read().split()[0]))
        up = f"{s//86400}h {(s%86400)//3600}j {(s%3600)//60}m"
    except Exception: up = "-"
    x_on = subprocess.run(["pgrep", "-f", f"{XRAY_BIN} run"], stdout=subprocess.DEVNULL).returncode == 0
    p_on = subprocess.run(["pgrep", "-f", "proxy.py"], stdout=subprocess.DEVNULL).returncode == 0
    return cpu, m_str, mp, d_str, dp, up, x_on, p_on
def page_html(st, msg=""):
    cpu, m_str, mp, d_str, dp, up, x_on, p_on = stats()
    xd, nsd, pk = html.escape(st.get("xray_domain","")), html.escape(st.get("ns_domain","")), html.escape(st.get("pub_key",""))
    dp_sel = st.get("dns_proto", "vless")
    cards = ""
    for i, u in enumerate(st.get("users", [])):
        nm, uid, exp = html.escape(u["name"]), html.escape(u["uuid"]), html.escape(u.get("expired","-"))
        vl_tls = f"vless://{uid}@{xd}:443?encryption=none&security=tls&type=ws&host={xd}&sni={xd}&path=%2Fvless#{urllib.parse.quote(nm+'-VLESS-TLS')}"
        vl_enh = f"vless://{uid}@{xd}:80?encryption=none&security=none&type=ws&host={xd}&path=%2Fvless#{urllib.parse.quote(nm+'-VLESS-ENH')}"
        vm_tls = vmess_uri(nm+"-VMESS-TLS", xd, 443, uid, "/vmess", "tls")
        vm_enh = vmess_uri(nm+"-VMESS-ENH", xd, 80, uid, "/vmess", "")
        tr_tls = f"trojan://{uid}@{xd}:443?security=tls&type=ws&host={xd}&sni={xd}&path=%2Ftrojan#{urllib.parse.quote(nm+'-TROJAN-TLS')}"
        tr_enh = f"trojan://{uid}@{xd}:80?security=none&type=ws&host={xd}&path=%2Ftrojan#{urllib.parse.quote(nm+'-TROJAN-ENH')}"
        if dp_sel == "trojan":
            dns_lnk = f"trojan://{uid}@112.215.203.254:53?security=none&type=dnstt&domain={nsd}&publicKey={pk}#{urllib.parse.quote(nm+'-TROJAN-DNS')}"
        elif dp_sel == "vmess":
            dns_lnk = f"vmess://{uid}@112.215.203.254:53?encryption=auto&security=none&type=dnstt&domain={nsd}&publicKey={pk}#{urllib.parse.quote(nm+'-VMESS-DNS')}"
        else:
            dns_lnk = f"vless://{uid}@112.215.203.254:53?encryption=none&security=none&type=dnstt&domain={nsd}&publicKey={pk}#{urllib.parse.quote(nm+'-VLESS-DNS')}"

        cards += f'''<div class="u">
          <div><b>{nm}</b> <small>(Exp: {exp})</small><form method="POST" action="/del" style="float:right"><input type="hidden" name="i" value="{i}"><button class="del">Hapus</button></form></div>
          <div class="m">UUID / Pass: {uid}</div>
          <div class="r">
            <button type="button" onclick="cp('{html.escape(vl_tls)}')">VLESS TLS</button>
            <button type="button" class="s" onclick="cp('{html.escape(vl_enh)}')">VLESS Enh</button>
            <button type="button" onclick="cp('{html.escape(vm_tls)}')">VMess TLS</button>
            <button type="button" class="s" onclick="cp('{html.escape(vm_enh)}')">VMess Enh</button>
            <button type="button" onclick="cp('{html.escape(tr_tls)}')">Trojan TLS</button>
            <button type="button" class="s" onclick="cp('{html.escape(tr_enh)}')">Trojan Enh</button>
            <button type="button" class="g" onclick="cp('{html.escape(dns_lnk)}')">SlowDNS ({dp_sel.upper()})</button>
          </div></div>'''

    opts = "".join([f'<option value="{p}" {"selected" if dp_sel==p else ""}>{p.upper()}</option>' for p in ("vless","vmess","trojan")])
    return f'''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Xray Multi-Protocol Panel</title><style>body{{background:#0b1120;color:#e2e8f0;font-family:sans-serif;padding:12px;margin:0}}.w{{max-width:760px;margin:auto}}.sg{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:8px;margin:12px 0}}.sb,.c{{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:12px;margin-bottom:12px}}.bar{{height:5px;background:#0f172a;border-radius:4px;margin-top:6px}}.fl{{height:100%;background:#38bdf8}}input,select{{width:100%;box-sizing:border-box;padding:8px;margin:4px 0 10px;background:#0f172a;border:1px solid #475569;color:#fff;border-radius:6px}}button{{background:#0284c7;color:#fff;border:0;padding:7px 10px;border-radius:6px;font-weight:600;font-size:12px;cursor:pointer}}.s{{background:#334155}}.g{{background:#0d9488}}.del{{background:#dc2626;padding:4px 8px;font-size:11px}}.u{{background:#0f172a;padding:10px;border-radius:8px;margin-bottom:8px;border:1px solid #334155}}.m{{font-family:monospace;font-size:11px;color:#94a3b8;margin:6px 0;word-break:break-all}}.r{{display:flex;gap:5px;flex-wrap:wrap}}.on{{color:#4ade80;font-size:12px}}.off{{color:#f87171;font-size:12px}}</style></head><body><div class="w">
    <div style="display:flex;justify-content:space-between;align-items:center"><h3 style="margin:0;color:#38bdf8">Xray Multi-Protocol + SlowDNS</h3><div><span class="{'on' if x_on else 'off'}">● Xray</span> <span class="{'on' if p_on else 'off'}">● Proxy</span> <a href="/logout" style="color:#94a3b8;font-size:12px;margin-left:8px">Out</a></div></div>
    {f'<div style="background:#065f46;padding:8px;border-radius:6px;margin-top:10px;font-size:13px">{html.escape(msg)}</div>' if msg else ''}
    <div class="sg">
      <div class="sb"><small>CPU</small><div><b>{cpu}%</b></div><div class="bar"><div class="fl" style="width:{cpu}%"></div></div></div>
      <div class="sb"><small>RAM ({m_str})</small><div><b>{mp}%</b></div><div class="bar"><div class="fl" style="width:{mp}%"></div></div></div>
      <div class="sb"><small>Disk ({d_str})</small><div><b>{dp}%</b></div><div class="bar"><div class="fl" style="width:{dp}%"></div></div></div>
      <div class="sb"><small>Uptime</small><div><b>{up}</b></div><small style="color:#94a3b8">WS:8080 | DNS:5300</small></div>
    </div>
    <div class="c"><b>Setting Domain Xray, NS SlowDNS & Protokol DNS</b><form method="POST" action="/dom" style="margin-top:8px">
      <label>Domain Utama Xray (WS / CDN)</label><input name="xd" value="{xd}" required>
      <label>Domain NS SlowDNS</label><input name="nsd" value="{nsd}" required>
      <label>Protokol Aktif di Port SlowDNS (UDP 53 -> 5300)</label><select name="dp">{opts}</select>
      <label>SlowDNS Public Key</label><div class="m" id="pk">{pk}</div>
      <div class="r"><button type="submit">Simpan & Restart</button><button type="button" class="s" onclick="cp(document.getElementById('pk').innerText)">Copy Key</button><button type="submit" formaction="/key" class="g">Reset Key</button></div>
    </form></div>
    <div class="c"><b>Create Akun All-in-One (VLESS + VMess + Trojan)</b><form method="POST" action="/add" style="margin-top:8px">
      <input name="nm" placeholder="Username" required><input name="dy" type="number" value="30" required>
      <button type="submit">+ Buat Akun Multi-Protokol</button>
    </form></div>
    <div class="c"><b>Daftar Akun ({len(st.get("users",[]))})</b><div style="margin-top:8px">{cards or '<small>Kosong</small>'}</div></div>
    </div><script>function cp(t){{navigator.clipboard.writeText(t).then(()=>alert("Link berhasil disalin!"))}}</script></body></html>'''

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def auth(self):
        c = http.cookies.SimpleCookie(self.headers.get("Cookie"))
        return "sid" in c and c["sid"].value in SESSIONS
    def out(self, body, st=200, hdr=None):
        b = body.encode()
        self.send_response(st); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(b)))
        for k, v in (hdr or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(b)
    def go(self, loc, hdr=None):
        self.send_response(302); self.send_header("Location", loc)
        for k, v in (hdr or {}).items(): self.send_header(k, v)
        self.end_headers()
    def do_GET(self):
        p = urllib.parse.urlparse(self.path)
        if p.path == "/logout": return self.go("/", {"Set-Cookie": "sid=; Max-Age=0; Path=/"})
        if not self.auth(): return self.out('<!doctype html><html><body style="background:#0f172a;color:#fff;font-family:sans-serif;display:flex;justify-content:center;align-items:center;height:100vh"><form method="POST" action="/login" style="background:#1e293b;padding:20px;border-radius:10px"><h3>Login Panel</h3><input name="u" placeholder="User" style="display:block;margin:8px 0;padding:8px"><input name="p" type="password" placeholder="Pass" style="display:block;margin:8px 0;padding:8px"><button style="width:100%;padding:8px;background:#0284c7;color:#fff;border:0">Login</button></form></body></html>')
        self.out(page_html(load_state(), urllib.parse.parse_qs(p.query).get("msg", [""])[0]))
    def do_POST(self):
        p = urllib.parse.urlparse(self.path).path
        f = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()).items()}
        st = load_state()
        if p == "/login":
            if f.get("u") == st["admin_user"] and f.get("p") == st["admin_pass"]:
                sid = secrets.token_hex(16); SESSIONS.add(sid)
                return self.go("/", {"Set-Cookie": f"sid={sid}; HttpOnly; Path=/"})
            return self.go("/")
        if not self.auth(): return self.go("/")
        if p == "/dom":
            st["xray_domain"], st["ns_domain"], st["dns_proto"] = f.get("xd","").strip(), f.get("nsd","").strip(), f.get("dp","vless").strip()
            save_state(st); sync_xray_config(st); restart_xray()
            return self.go("/?msg=Konfigurasi+tersimpan")
        if p == "/key":
            for l in subprocess.check_output([XRAY_BIN, "x25519"]).decode().splitlines():
                if "Private" in l: st["priv_key"] = l.split()[-1]
                elif "Public" in l: st["pub_key"] = l.split()[-1]
            save_state(st); sync_xray_config(st); restart_xray()
            return self.go("/?msg=Key+diperbarui")
        if p == "/add":
            uid = subprocess.check_output([XRAY_BIN, "uuid"]).decode().strip()
            exp = time.strftime("%Y-%m-%d", time.localtime(time.time() + int(f.get("dy",30))*86400))
            st["users"].append({"name": f.get("nm","user").strip(), "uuid": uid, "expired": exp})
            save_state(st); sync_xray_config(st); restart_xray()
            return self.go("/?msg=Akun+multi-protokol+dibuat")
        if p == "/del":
            i = int(f.get("i", -1))
            if 0 <= i < len(st["users"]): st["users"].pop(i)
            save_state(st); sync_xray_config(st); restart_xray()
            return self.go("/?msg=Akun+dihapus")

class S(socketserver.ThreadingMixIn, http.server.HTTPServer): daemon_threads = True
if __name__ == "__main__":
    st = load_state(); sync_xray_config(st)
    S(("0.0.0.0", PANEL_PORT), H).serve_forever()
