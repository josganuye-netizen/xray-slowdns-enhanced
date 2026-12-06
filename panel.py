import os, re, json, uuid, base64, time, socket, subprocess, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie

DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(DIR, "panel_state.json")
CFG_FILE = os.path.join(DIR, "config.json")
XRAY_BIN = os.path.join(DIR, "xray") if os.path.exists(os.path.join(DIR, "xray")) else "xray"

def gen_keys():
    try:
        out = subprocess.check_output([XRAY_BIN, "x25519"], stderr=subprocess.STDOUT).decode()
        pk = re.search(r"Private\s*key:\s*(\S+)", out, re.I)
        pb = re.search(r"Public\s*key:\s*(\S+)", out, re.I)
        if pk and pb: return pk.group(1), pb.group(1)
    except Exception: pass
    return "", ""

def sys_stats():
    cpu_p = 0.0
    try:
        def rd():
            v = [int(x) for x in open("/proc/stat").readline().split()[1:8]]
            return sum(v), v[3] + v[4]
        t1, i1 = rd(); time.sleep(0.15); t2, i2 = rd()
        if t2 > t1: cpu_p = round(100.0 * (1.0 - (i2 - i1) / (t2 - t1)), 1)
    except Exception: pass
    ru, rt, rp = 0, 0, 0.0
    try:
        m = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo") if len(l.split()) >= 2}
        rt = max(1, m.get("MemTotal", 1) // 1024)
        ru = max(0, (m.get("MemTotal", 0) - m.get("MemAvailable", m.get("MemFree", 0))) // 1024)
        rp = round(100.0 * ru / rt, 1)
    except Exception: pass
    du, dt, dp = 0.0, 0.0, 0.0
    try:
        s = os.statvfs("/")
        dt = round((s.f_blocks * s.f_frsize) / 1073741824, 1)
        du = round(((s.f_blocks - s.f_bfree) * s.f_frsize) / 1073741824, 1)
        if dt > 0: dp = round(100.0 * du / dt, 1)
    except Exception: pass
    up = "0h 0j 0m"
    try:
        sec = int(float(open("/proc/uptime").read().split()[0]))
        d, r = divmod(sec, 86400); h, r = divmod(r, 3600); mn, _ = divmod(r, 60)
        up = f"{d}h {h}j {mn}m"
    except Exception: pass
    return cpu_p, f"{ru}/{rt} MB", rp, f"{du}/{dt} GB", dp, up
def load_state():
    st = {"admin_pass": os.environ.get("PANEL_PASS", "admin123"), "xray_domain": "vital.joss.cc.cd", "bug_host": "ava.game.naver.com", "ns_domain": "", "priv_key": "", "pub_key": "", "users": []}
    if os.path.exists(DB_FILE):
        try: st.update(json.load(open(DB_FILE)))
        except Exception: pass
    if not st.get("pub_key") or not st.get("priv_key"):
        pk, pb = gen_keys()
        if pb:
            st["priv_key"], st["pub_key"] = pk, pb
            json.dump(st, open(DB_FILE, "w"), indent=2)
    return st

def port_up(p):
    try:
        with socket.create_connection(("127.0.0.1", p), timeout=0.3): return True
    except Exception: return False

def sync_xray_config(st):
    now = int(time.time())
    vless, vmess, trojan = [], [], []
    for u in st.get("users", []):
        if u.get("exp", 9999999999) <= now: continue
        p, uid, nm = u.get("proto", "vless"), u.get("uuid") or u.get("id"), u.get("name") or u.get("user", "user")
        if p == "vless": vless.append({"id": uid, "email": nm})
        elif p == "vmess": vmess.append({"id": uid, "alterId": 0, "email": nm})
        elif p == "trojan": trojan.append({"password": uid, "email": nm})
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"listen": "127.0.0.1", "port": 10001, "protocol": "vless", "settings": {"clients": vless, "decryption": "none"}, "streamSettings": {"network": "ws", "wsSettings": {"path": "/vless"}}},
            {"listen": "127.0.0.1", "port": 10002, "protocol": "vmess", "settings": {"clients": vmess}, "streamSettings": {"network": "ws", "wsSettings": {"path": "/vmess"}}},
            {"listen": "127.0.0.1", "port": 10003, "protocol": "trojan", "settings": {"clients": trojan}, "streamSettings": {"network": "ws", "wsSettings": {"path": "/trojan"}}},
            {"listen": "127.0.0.1", "port": 10004, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1", "port": 22, "network": "tcp"}}
        ],
        "outbounds": [{"protocol": "freedom"}]
    }
    json.dump(cfg, open(CFG_FILE, "w"), indent=2)

def save_state(st):
    json.dump(st, open(DB_FILE, "w"), indent=2)
    sync_xray_config(st)
    subprocess.Popen(f"pkill -f '{XRAY_BIN} run'; sleep 0.3; nohup {XRAY_BIN} run -c {CFG_FILE} > xray.log 2>&1 &", shell=True)
LOGIN_UI = """<!DOCTYPE html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Login Panel</title>
<style>body{background:#0f172a;color:#f8fafc;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.box{background:#1e293b;padding:24px;border-radius:14px;width:88%;max-width:330px;border:1px solid #334155}
h2{margin:0 0 16px;font-size:17px;text-align:center;color:#38bdf8}
input,button{width:100%;padding:12px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;box-sizing:border-box;margin-bottom:12px;font-size:14px}
button{background:#0284c7;border:none;font-weight:bold;cursor:pointer}.err{color:#f87171;font-size:13px;text-align:center;margin-bottom:10px}</style></head>
<body><form class="box" method="POST" action="/login"><h2>🔐 Xray Enhanced</h2>__ERR__
<input type="password" name="password" placeholder="Masukkan Password Panel" required autofocus>
<button type="submit">Masuk</button></form></body></html>"""

APP_UI = """<!DOCTYPE html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>Xray Panel</title>
<style>body{background:#0f172a;color:#f8fafc;font-family:sans-serif;margin:0;padding-bottom:30px}
.top{background:#1e293b;padding:13px 16px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #334155;position:sticky;top:0;z-index:20}
.dots{background:none;border:none;color:#fff;font-size:22px;cursor:pointer;padding:2px 10px;border-radius:8px}
.menu{display:none;position:absolute;right:14px;top:50px;background:#1e293b;border:1px solid #475569;border-radius:10px;min-width:175px;z-index:30;overflow:hidden}
.menu a{display:block;padding:12px 15px;color:#f8fafc;text-decoration:none;font-size:14px;border-bottom:1px solid #334155}
.menu a:last-child{border:none;color:#f87171}.wrap{max-width:500px;margin:14px auto;padding:0 14px}
.stat{display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap}
.pill{flex:1;min-width:95px;background:#1e293b;border:1px solid #334155;border-radius:10px;padding:8px 11px;font-size:12px;display:flex;align-items:center;justify-content:space-between}
.dot{width:9px;height:9px;border-radius:50%;display:inline-block}
.on{background:#22c55e;box-shadow:0 0 8px #22c55e}.off{background:#ef4444;box-shadow:0 0 8px #ef4444}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:9px;margin-bottom:14px}
.mbox{background:#1e293b;border:1px solid #334155;border-radius:11px;padding:11px 12px}
.mlbl{font-size:11px;color:#94a3b8;margin-bottom:3px}.mval{font-size:16px;font-weight:bold;color:#f8fafc;margin-bottom:6px}
.bar{height:5px;background:#0f172a;border-radius:4px;overflow:hidden}.fill{height:100%;background:#38bdf8;border-radius:4px}
.card{background:#1e293b;padding:15px;border-radius:12px;margin-bottom:15px;border:1px solid #334155}
h3{margin:0 0 12px;font-size:15px;color:#38bdf8}label{font-size:12px;color:#94a3b8;display:block;margin-bottom:4px}
input,select{width:100%;padding:10px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;box-sizing:border-box;margin-bottom:10px;font-size:14px}
.btn{width:100%;padding:11px;border-radius:8px;border:none;background:#0284c7;color:#fff;font-weight:bold;cursor:pointer}
.it{background:#0f172a;padding:11px;border-radius:9px;margin-bottom:9px;border:1px solid #334155}
.row{display:flex;gap:6px;margin-top:8px}.bm{flex:1;padding:7px;font-size:12px;border-radius:6px;border:none;background:#334155;color:#fff;cursor:pointer}
.bd{background:#991b1b;flex:0 0 auto;padding:7px 10px}.hide{display:none}
.kbox{background:#0f172a;border:1px dashed #38bdf8;padding:9px;border-radius:8px;font-size:11px;word-break:break-all;margin-bottom:10px;color:#bae6fd}</style></head><body>
<div class="top"><b style="color:#38bdf8">⚡ __DOM__</b><button class="dots" onclick="tm()">&#8942;</button>
<div class="menu" id="m"><a href="#" onclick="st('acc')">➕ Create & Akun</a><a href="#" onclick="st('set')">⚙️ Settings</a><a href="/logout">🚪 Keluar</a></div></div>
<div class="wrap">
<div class="stat">
  <div class="pill"><span>Xray Core</span><span class="dot __SX__"></span></div>
  <div class="pill"><span>Proxy __PORT__</span><span class="dot __SP__"></span></div>
  <div class="pill"><span>SlowDNS</span><span class="dot __SD__"></span></div>
</div>
<div class="grid">
  <div class="mbox"><div class="mlbl">CPU</div><div class="mval">__CP__%</div><div class="bar"><div class="fill" style="width:__CP__%"></div></div></div>
  <div class="mbox"><div class="mlbl">RAM (__RT__)</div><div class="mval">__RP__%</div><div class="bar"><div class="fill" style="width:__RP__%"></div></div></div>
  <div class="mbox"><div class="mlbl">Disk (__DT__)</div><div class="mval">__DP__%</div><div class="bar"><div class="fill" style="width:__DP__%"></div></div></div>
  <div class="mbox"><div class="mlbl">Uptime</div><div class="mval" style="margin-bottom:3px">__UP__</div><div style="font-size:10px;color:#64748b">WS:__PORT__ | DNS:10004</div></div>
</div>
<div id="t-acc"><div class="card"><h3>➕ Create Akun</h3><form method="POST" action="/create">
<label>Username</label><input name="name" placeholder="dan-vless" required>
<label>Protokol</label><select name="proto"><option value="vless">VLESS WS</option><option value="vmess">VMess WS</option><option value="trojan">Trojan WS</option></select>
<label>Bug Host</label><input name="bug" value="__BUG__"><label>Masa Aktif (Hari)</label><input type="number" name="days" value="30" min="1">
<button class="btn" type="submit">Buat Akun</button></form></div><div class="card"><h3>📋 Akun Aktif (__CNT__)</h3>__LIST__</div></div>
<div id="t-set" class="hide"><div class="card"><h3>⚙️ Settings & SlowDNS</h3>
<label>SlowDNS Public Key (Otomatis)</label><div class="kbox" onclick="cp('__PUB__')">__PUB__ <small style="color:#38bdf8">[Ketuk Salin]</small></div>
<form method="POST" action="/settings">
<label>Domain Host</label><input name="xray_domain" value="__DOM__" required>
<label>Default Bug Host</label><input name="bug_host" value="__BUG__" required>
<label>Password Panel</label><input name="admin_pass" value="__PASS__" required>
<label>SlowDNS NS Domain</label><input name="ns_domain" value="__NS__" placeholder="ns.domainkamu.my.id">
<label>SlowDNS Public Key</label><input name="pub_key" value="__PUB__">
<button class="btn" type="submit">Simpan Settings</button></form>
<form method="POST" action="/regen" style="margin-top:8px"><button class="btn" style="background:#334155" type="submit">🔄 Generate Ulang Key SlowDNS</button></form></div></div></div>
<script>function tm(){var m=document.getElementById('m');m.style.display=m.style.display==='block'?'none':'block';}
function st(t){document.getElementById('t-acc').className=t==='acc'?'':'hide';document.getElementById('t-set').className=t==='set'?'':'hide';document.getElementById('m').style.display='none';}
function cp(t){navigator.clipboard.writeText(t);alert('Tersalin!');}</script></body></html>"""
class H(BaseHTTPRequestHandler):
    def ok(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return "auth" in c and c["auth"].value == load_state()["admin_pass"]
    def go(self, u, ck=None):
        self.send_response(302); self.send_header("Location", u)
        if ck: self.send_header("Set-Cookie", ck)
        self.end_headers()
    def out(self, h):
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.end_headers(); self.wfile.write(h.encode())
    def do_GET(self):
        if self.path == "/logout": return self.go("/", "auth=; Path=/; Max-Age=0")
        if self.path.startswith("/del?") and self.ok():
            uid = urllib.parse.parse_qs(self.path.split("?", 1)[1]).get("id", [""])[0]
            st = load_state(); st["users"] = [u for u in st["users"] if (u.get("uuid") or u.get("id")) != uid]; save_state(st)
            return self.go("/")
        if not self.ok(): return self.out(LOGIN_UI.replace("__ERR__", ""))
        st = load_state(); dom = st["xray_domain"]; rows = ""
        for u in st.get("users", []):
            pr, uid, nm, bg = u.get("proto", "vless"), u.get("uuid") or u.get("id"), u.get("name") or u.get("user"), u.get("bug") or st["bug_host"]
            lk = f"vless://{uid}@{bg}:80?encryption=none&security=none&type=ws&host={dom}&path=%2F{pr}#{urllib.parse.quote(nm)}" if pr != "vmess" else "vmess://" + base64.b64encode(json.dumps({"v":"2","ps":nm,"add":bg,"port":"80","id":uid,"aid":"0","net":"ws","type":"none","host":dom,"path":f"/{pr}","tls":""}).encode()).decode()
            if pr == "trojan": lk = f"trojan://{uid}@{bg}:80?security=none&type=ws&host={dom}&path=%2Ftrojan#{urllib.parse.quote(nm)}"
            py = f"GET / HTTP/1.1[crlf]Host: {bg}[crlf]Upgrade: websocket[crlf][crlf]GET /{pr} HTTP/1.1[crlf]Host: {dom}[crlf]Upgrade: websocket[crlf][crlf][split]HTTP/ 200 OK[crlf][crlf]"
            rows += f"<div class='it'><b>{nm}</b> <small>({pr.upper()})</small><div class='row'><button class='bm' onclick='cp({json.dumps(lk)})'>Salin Link</button><button class='bm' onclick='cp({json.dumps(py)})'>Payload</button><a href='/del?id={uid}'><button class='bm bd' type='button'>Hapus</button></a></div></div>"
        pt = str(os.environ.get("PORT", 8080))
        sx = "on" if port_up(10001) else "off"
        sp = "on" if port_up(int(pt)) else "off"
        sd = "on" if (port_up(10004) and st.get("pub_key")) else "off"
        cp, rt, rp, dt, dp, up = sys_stats()
        pg = (APP_UI.replace("__DOM__", dom).replace("__BUG__", st["bug_host"]).replace("__PASS__", st["admin_pass"])
              .replace("__NS__", st.get("ns_domain","")).replace("__PUB__", st.get("pub_key") or "Belum tersedia")
              .replace("__CNT__", str(len(st.get("users",[])))).replace("__LIST__", rows or "<small style='color:#64748b'>Kosong</small>")
              .replace("__SX__", sx).replace("__SP__", sp).replace("__SD__", sd).replace("__PORT__", pt)
              .replace("__CP__", str(cp)).replace("__RT__", rt).replace("__RP__", str(rp))
              .replace("__DT__", dt).replace("__DP__", str(dp)).replace("__UP__", up))
        self.out(pg)
    def do_POST(self):
        f = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        g = lambda k, d="": f.get(k, [d])[0].strip(); st = load_state()
        if self.path == "/login":
            return self.go("/", f"auth={st['admin_pass']}; Path=/; HttpOnly") if g("password") == st["admin_pass"] else self.out(LOGIN_UI.replace("__ERR__", "<div class='err'>Password salah!</div>"))
        if not self.ok(): return self.go("/")
        if self.path == "/create":
            st["users"].append({"name": g("name"), "proto": g("proto", "vless"), "uuid": str(uuid.uuid4()), "bug": g("bug", st["bug_host"]), "exp": int(time.time()) + int(g("days", "30")) * 86400}); save_state(st)
        elif self.path == "/regen":
            pk, pb = gen_keys()
            if pb: st["priv_key"], st["pub_key"] = pk, pb; save_state(st)
        elif self.path == "/settings":
            for k in ["xray_domain", "bug_host", "admin_pass", "ns_domain", "pub_key"]:
                if g(k) or k in ["ns_domain", "pub_key"]: st[k] = g(k)
            save_state(st); return self.go("/", f"auth={st['admin_pass']}; Path=/; HttpOnly")
        self.go("/")
    def do_HEAD(self): self.send_response(200); self.end_headers()
    def log_message(self, *a): pass

if __name__ == "__main__":
    sync_xray_config(load_state())
    ThreadingHTTPServer(("0.0.0.0", 8888), H).serve_forever()
