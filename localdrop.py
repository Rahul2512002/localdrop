import argparse
import hmac
import json
import os
import secrets
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DISC_PORT = 48765  
BEACON_EVERY = 3  
PEER_TTL = 10  

STATE = {
    "pin": None,  
    "session": secrets.token_hex(16),  
    "dir": "",
    "name": socket.gethostname(),
    "port": 8000,
    "id": secrets.token_hex(4),
}
PEERS = {}  
LOCK = threading.Lock()
FAILS = {}  

# --------------------------------------------------------------------------- UI
STYLE = r"""
:root{--bg:#f5f5f7;--card:#fff;--text:#1d1d1f;--muted:#6e6e73;--accent:#0a84ff;--line:#d2d2d7}
@media (prefers-color-scheme:dark){:root{--bg:#000;--card:#1c1c1e;--text:#f5f5f7;--muted:#98989d;--line:#3a3a3c}}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--text);padding:20px}
main{max-width:640px;margin:0 auto}
h1{font-size:28px;margin:8px 0 4px}
p.sub{color:var(--muted);margin:4px 0 12px}
.card{background:var(--card);border-radius:16px;padding:18px;margin-bottom:16px}
#drop{border:2px dashed var(--line);text-align:center;padding:36px 16px;cursor:pointer;border-radius:14px}
#drop.over{border-color:var(--accent);background:rgba(10,132,255,.08)}
button{background:var(--accent);color:#fff;border:0;border-radius:10px;padding:9px 16px;font-size:15px;cursor:pointer}
button.ghost{background:transparent;color:#ff453a;padding:6px 8px}
input{width:100%;padding:12px;font-size:20px;letter-spacing:6px;text-align:center;border:1px solid var(--line);border-radius:10px;background:var(--bg);color:var(--text);margin:12px 0}
.file,.peer{display:flex;align-items:center;gap:10px;padding:12px 0;border-bottom:1px solid var(--line)}
.file:last-child,.peer:last-child{border:0}
.file a,.peer a{flex:1;color:var(--accent);text-decoration:none;word-break:break-all}
small{color:var(--muted);white-space:nowrap}
.bar{height:6px;background:var(--line);border-radius:3px;margin-top:8px;overflow:hidden}
.bar i{display:block;height:100%;width:0;background:var(--accent)}
.up{margin-top:10px;font-size:14px}
.err{color:#ff453a}
"""

LOGIN = (
    r"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>LocalDrop</title>
<style>"""
    + STYLE
    + r"""</style></head><body><main><div class="card">
<h1>LocalDrop</h1><p class="sub">Enter the PIN shown on the host computer.</p>
<form method="post" action="/login">
<input name="pin" inputmode="numeric" autocomplete="off" autofocus placeholder="••••">
@@ERR@@<button style="width:100%">Unlock</button></form></div></main></body></html>"""
)

PAGE = (
    r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>LocalDrop</title>
<style>"""
    + STYLE
    + r"""</style></head><body><main>
<h1>LocalDrop</h1>
<p class="sub">You're connected to <b id="me"></b>. No internet. No account.</p>

<div class="card">
  <div id="drop">Tap to choose files or drop them here</div>
  <input id="pick" type="file" multiple hidden>
  <div id="uploads"></div>
</div>

<div class="card"><strong>Files on this device</strong><div id="list"></div></div>

<div class="card"><strong>Nearby devices</strong>
  <p class="sub">Open one to send files to it.</p><div id="peers"></div></div>
</main>
<script>
const $ = s => document.querySelector(s);
const drop = $("#drop"), pick = $("#pick");
drop.onclick = () => pick.click();
pick.onchange = () => { [...pick.files].forEach(send); pick.value = ""; };
["dragenter","dragover"].forEach(e => drop.addEventListener(e, ev => {ev.preventDefault();drop.classList.add("over")}));
["dragleave","drop"].forEach(e => drop.addEventListener(e, ev => {ev.preventDefault();drop.classList.remove("over")}));
drop.addEventListener("drop", ev => [...ev.dataTransfer.files].forEach(send));
const fmt = n => {const u=["B","KB","MB","GB","TB"];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+" "+u[i]};

function send(file){
  const row = document.createElement("div"); row.className = "up";
  row.innerHTML = '<span></span><div class="bar"><i></i></div>';
  const label = row.querySelector("span"), bar = row.querySelector("i");
  label.textContent = file.name + " (" + fmt(file.size) + ")";
  $("#uploads").prepend(row);
  const x = new XMLHttpRequest();
  x.open("POST", "/up");
  x.setRequestHeader("X-Filename", encodeURIComponent(file.name));
  x.upload.onprogress = e => { if(e.lengthComputable) bar.style.width = (e.loaded/e.total*100)+"%"; };
  x.onload = () => { bar.style.width = "100%"; label.textContent += x.status===200 ? "  ✓ sent" : "  ✗ failed"; refresh(); };
  x.onerror = () => label.textContent += "  ✗ failed";
  x.send(file);
}

async function refresh(){
  try{
    const info = await (await fetch("/info")).json();
    $("#me").textContent = info.name;

    const files = await (await fetch("/files")).json();
    const box = $("#list"); box.innerHTML = "";
    if(!files.length) box.innerHTML = '<p class="sub">Nothing here yet.</p>';
    files.forEach(f => {
      const d = document.createElement("div"); d.className = "file";
      const a = document.createElement("a");
      a.href = "/dl/" + encodeURIComponent(f.name); a.setAttribute("download", f.name); a.textContent = f.name;
      const s = document.createElement("small"); s.textContent = fmt(f.size);
      const b = document.createElement("button"); b.className = "ghost"; b.textContent = "Delete";
      b.onclick = async () => { await fetch("/del/" + encodeURIComponent(f.name), {method:"POST"}); refresh(); };
      d.append(a, s, b); box.append(d);
    });

    const peers = await (await fetch("/peers")).json();
    const pb = $("#peers"); pb.innerHTML = "";
    if(!peers.length) pb.innerHTML = '<p class="sub">No other devices found yet.</p>';
    peers.forEach(p => {
      const d = document.createElement("div"); d.className = "peer";
      const a = document.createElement("a"); a.href = "http://" + p.ip + ":" + p.port + "/"; a.target = "_blank";
      a.textContent = p.name;
      const s = document.createElement("small"); s.textContent = p.ip + (p.pin ? " 🔒" : "");
      d.append(a, s); pb.append(d);
    });
  }catch(e){}
}
refresh(); setInterval(refresh, 3000);
</script></body></html>"""
)


# ----------------------------------------------------------------------- helpers
def safe_name(name):
    name = os.path.basename(urllib.parse.unquote(name).replace("\\", "/")).strip()
    name = "".join(c for c in name if c not in '<>:"|?*\x00' and ord(c) >= 32)
    return name or "file"


def unique_path(name):
    base, ext = os.path.splitext(name)
    path, i = os.path.join(STATE["dir"], name), 1
    while os.path.exists(path):
        path = os.path.join(STATE["dir"], "%s (%d)%s" % (base, i, ext))
        i += 1
    return path


def local_ips():
    """LAN addresses of this machine; works with no internet."""
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))  # nothing is actually sent
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    return sorted(i for i in ips if not i.startswith("127."))


# --------------------------------------------------------------------- discovery
def disc_socket():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(("", DISC_PORT))
    return s


def beacon_loop():
    """Announce this device on the local network every few seconds."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    msg = json.dumps({
        "app": "localdrop", "id": STATE["id"], "name": STATE["name"],
        "port": STATE["port"], "pin": STATE["pin"] is not None,
    }).encode()
    while True:
        targets = ["255.255.255.255"]
        for ip in local_ips():  
            parts = ip.split(".")
            targets.append(".".join(parts[:3] + ["255"]))
        for t in set(targets):
            try:
                s.sendto(msg, (t, DISC_PORT))
            except OSError:
                pass
        time.sleep(BEACON_EVERY)


def listen_loop(sock, sink, lock, own_id=None):
    while True:
        try:
            data, addr = sock.recvfrom(2048)
            info = json.loads(data.decode())
            if info.get("app") != "localdrop" or info.get("id") == own_id:
                continue
            with lock:
                sink[info["id"]] = {
                    "name": str(info.get("name", "device"))[:60], "ip": addr[0],
                    "port": int(info["port"]), "pin": bool(info.get("pin")),
                    "seen": time.time(),
                }
        except (ValueError, KeyError, OSError):
            continue


def live_peers():
    now = time.time()
    with LOCK:
        for k in [k for k, v in PEERS.items() if now - v["seen"] > PEER_TTL]:
            del PEERS[k]
        return sorted(PEERS.values(), key=lambda p: p["name"].lower())


# ------------------------------------------------------------------------ server
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="text/plain; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        pin = STATE["pin"]
        if pin is None:
            return True
        hp = self.headers.get("X-Pin")
        if hp and hmac.compare_digest(hp, pin):
            return True
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "ld" and hmac.compare_digest(v, STATE["session"]):
                return True
        return False

    def _locked(self):
        count, until = FAILS.get(self.client_address[0], (0, 0))
        return count >= 5 and time.time() < until

    def do_GET(self):
        path = self.path.split("?")[0]
        if not self._authed():
            if path == "/":
                return self._send(200, LOGIN.replace("@@ERR@@", ""), "text/html; charset=utf-8")
            return self._send(401, "PIN required")
        if path == "/":
            return self._send(200, PAGE, "text/html; charset=utf-8")
        if path == "/info":
            return self._send(200, json.dumps({"name": STATE["name"]}), "application/json")
        if path == "/peers":
            return self._send(200, json.dumps(live_peers()), "application/json")
        if path == "/files":
            items = []
            with LOCK:
                for n in os.listdir(STATE["dir"]):
                    p = os.path.join(STATE["dir"], n)
                    if os.path.isfile(p):
                        items.append({"name": n, "size": os.path.getsize(p), "t": os.path.getmtime(p)})
            items.sort(key=lambda x: -x["t"])
            return self._send(200, json.dumps(items), "application/json")
        if path.startswith("/dl/"):
            p = os.path.join(STATE["dir"], safe_name(path[4:]))
            if not os.path.isfile(p):
                return self._send(404, "Not found")
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(os.path.getsize(p)))
            self.send_header("Content-Disposition",
                             "attachment; filename*=UTF-8''" + urllib.parse.quote(os.path.basename(p)))
            self.end_headers()
            with open(p, "rb") as f:
                while True:
                    chunk = f.read(1 << 20)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            return
        self._send(404, "Not found")

    def do_POST(self):
        ip = self.client_address[0]
        if self.path == "/login":
            length = int(self.headers.get("Content-Length", 0))
            form = urllib.parse.parse_qs(self.rfile.read(min(length, 1024)).decode(errors="ignore"))
            given = (form.get("pin") or [""])[0].strip()
            if self._locked():
                return self._send(429, LOGIN.replace("@@ERR@@", '<p class="err">Too many tries. Wait a minute.</p>'),
                                  "text/html; charset=utf-8")
            if STATE["pin"] is None or hmac.compare_digest(given, STATE["pin"]):
                FAILS.pop(ip, None)
                return self._send(303, "", extra={
                    "Location": "/",
                    "Set-Cookie": "ld=%s; Path=/; HttpOnly; SameSite=Lax" % STATE["session"],
                })
            count, _ = FAILS.get(ip, (0, 0))
            FAILS[ip] = (count + 1, time.time() + 60)
            return self._send(401, LOGIN.replace("@@ERR@@", '<p class="err">Wrong PIN.</p>'), "text/html; charset=utf-8")

        if not self._authed():
            return self._send(401, "PIN required")

        if self.path == "/up":
            name = safe_name(self.headers.get("X-Filename", "file"))
            remaining = int(self.headers.get("Content-Length", 0))
            with LOCK:
                dest = unique_path(name)
                open(dest, "wb").close()
            with open(dest, "wb") as f:
                while remaining > 0:
                    chunk = self.rfile.read(min(1 << 20, remaining))
                    if not chunk:
                        break
                    f.write(chunk)
                    remaining -= len(chunk)
            print("  received: %s  (from %s)" % (os.path.basename(dest), ip))
            return self._send(200, "ok")
        if self.path.startswith("/del/"):
            p = os.path.join(STATE["dir"], safe_name(self.path[5:]))
            if os.path.isfile(p):
                os.remove(p)
            return self._send(200, "ok")
        self._send(404, "Not found")


def serve(args):
    STATE["port"] = args.port
    STATE["dir"] = os.path.abspath(args.dir)
    STATE["name"] = args.name or socket.gethostname()
    os.makedirs(STATE["dir"], exist_ok=True)
    if args.pin is None:
        STATE["pin"] = "%04d" % secrets.randbelow(10000)
    elif args.pin.lower() == "none":
        STATE["pin"] = None
    else:
        STATE["pin"] = args.pin

    try:
        server = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    except OSError as e:
        sys.exit("Cannot start on port %d: %s (try --port 8001)" % (args.port, e))

    try:
        sock = disc_socket()
        threading.Thread(target=listen_loop, args=(sock, PEERS, LOCK, STATE["id"]), daemon=True).start()
        threading.Thread(target=beacon_loop, daemon=True).start()
        discovery = True
    except OSError:
        discovery = False

    ips = local_ips() or ["<your-ip>"]
    print("\n  LocalDrop is running as \"%s\".  Files saved in: %s" % (STATE["name"], STATE["dir"]))
    print("  PIN: %s" % (STATE["pin"] or "(none)"))
    print("  On any device on the same Wi-Fi / hotspot, open:\n")
    for ip in ips:
        print("      http://%s:%d" % (ip, args.port))
    if not discovery:
        print("\n  (Auto-discovery unavailable: UDP port %d is busy.)" % DISC_PORT)
    try:
        import qrcode  # optional: pip install qrcode
        qr = qrcode.QRCode(border=1)
        qr.add_data("http://%s:%d" % (ips[0], args.port))
        qr.print_ascii(invert=True)
    except Exception:
        print("\n  (Tip: 'pip install qrcode' prints a scannable QR code here.)")
    print("\n  Ctrl+C to stop.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Stopped.")


# --------------------------------------------------------------------- CLI sender
def send(args):
    for f in args.files:
        if not os.path.isfile(f):
            sys.exit("Not a file: %s" % f)
    found, lock = {}, threading.Lock()
    try:
        sock = disc_socket()
    except OSError as e:
        sys.exit("Cannot listen for devices: %s" % e)
    threading.Thread(target=listen_loop, args=(sock, found, lock), daemon=True).start()
    print("Looking for nearby devices...")
    time.sleep(BEACON_EVERY + 1.5)
    with lock:
        peers = sorted(found.values(), key=lambda p: p["name"].lower())
    if args.to:
        peers = [p for p in peers if args.to.lower() in p["name"].lower()]
    if not peers:
        sys.exit("No devices found. Is LocalDrop running on the other device, on the same network?")
    if len(peers) == 1:
        target = peers[0]
    else:
        for i, p in enumerate(peers, 1):
            print("  %d) %s  (%s)" % (i, p["name"], p["ip"]))
        try:
            target = peers[int(input("Send to which device? ")) - 1]
        except (ValueError, IndexError):
            sys.exit("Cancelled.")
    for path in args.files:
        size = os.path.getsize(path)
        headers = {
            "X-Filename": urllib.parse.quote(os.path.basename(path)),
            "Content-Length": str(size),
            "Content-Type": "application/octet-stream",
        }
        if args.pin:
            headers["X-Pin"] = args.pin
        url = "http://%s:%d/up" % (target["ip"], target["port"])
        with open(path, "rb") as fh:
            req = urllib.request.Request(url, data=fh, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=60):
                    print("  sent %s -> %s" % (os.path.basename(path), target["name"]))
            except urllib.error.HTTPError as e:
                msg = "wrong or missing --pin" if e.code == 401 else "HTTP %d" % e.code
                sys.exit("  failed: %s (%s)" % (os.path.basename(path), msg))
            except OSError as e:
                sys.exit("  failed: %s (%s)" % (os.path.basename(path), e))


def main():
    p = argparse.ArgumentParser(description="LocalDrop - offline file sharing")
    sub = p.add_subparsers(dest="cmd")
    p.add_argument("--pin", help="PIN (4+ digits), or 'none'. Default: random")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--dir", default="localdrop_files", help="where received files go")
    p.add_argument("--name", help="device name shown to others")
    s = sub.add_parser("send", help="send files to a nearby device")
    s.add_argument("files", nargs="+")
    s.add_argument("--to", help="part of the target device's name")
    s.add_argument("--pin", dest="pin", help="the target device's PIN")
    args = p.parse_args()
    if args.cmd == "send":
        send(args)
    else:
        serve(args)


if __name__ == "__main__":
    main()