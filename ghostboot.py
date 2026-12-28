#!/usr/bin/env python3
"""ghostboot - boot a clone of a Proxmox container inside a fake internet and
report everything it tried to do to the outside world. "rehearse" uses three
clones, two unchanged and one changed, and reports only the difference.

Prototype: unprivileged LXC containers only. Standard library only. Run as root on the host.

  ghostboot.py run 105 --seconds 90 --out /root/ghostboot
  ghostboot.py rehearse 105 --change update.sh
  ghostboot.py compare before.json after.json
"""
import argparse, collections, contextlib, ctypes, hashlib, http.client, ipaddress, json, multiprocessing, os, pwd, re, signal, socket, ssl, stat
import struct, subprocess, sys, tempfile, threading, time, urllib.parse



def use_names(ctid):
    """Every clone id has its own bridge, namespace and rules, so runs can overlap."""
    global BR, NS, VH, VN, TABLE, SNAP
    BR, NS, VH, VN = f"gbr{ctid}", f"gb{ctid}", f"gbh{ctid}", f"gbn{ctid}"
    TABLE = SNAP = f"ghostboot{ctid}"


use_names(9900)
TCP_PORT, DNS_PORT = 15000, 15353
MAX_EVENTS = 20000


def die(text):
    print(text, file=sys.stderr)
    sys.exit(2)


def sh(*cmd, stdin=None, check=True):
    r = subprocess.run(cmd, input=stdin, text=True, capture_output=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {(r.stderr or r.stdout).strip()[-400:]}")
    return r.stdout


# ---------------------------------------------------------------- redaction
def mask_path(target):
    """Keep the shape of a URL, never its secrets."""
    path, _, query = target.partition("?")
    parts = ["<id>" if p.isdigit() else "<masked>" if len(p) >= 16 and re.search(r"\d", p) else p[:60]
             for p in path.split("/")]
    keys = [re.sub(r"[^\w.\[\]-]", "", q.split("=")[0])[:30] for q in query.split("&") if q]
    return "/".join(parts) + ("?" + "&".join(k + "=…" for k in keys) if keys else "")


def domain_of(address):
    m = re.search(r"@([A-Za-z0-9.-]+)", address)
    return m.group(1).lower() if m else "?"


# ------------------------------------------------------------- package gate
MIRROR = re.compile(r"(deb|security|ftp\.[a-z]{2})\.debian\.org|(([a-z]{2}\.)?archive|security|ports)\.ubuntu\.com")
PACKAGE_PATH = re.compile(r"(/(debian|debian-security|ubuntu|ubuntu-ports))?/(dists|pool)/[A-Za-z0-9._+~%:=,@/-]{1,300}")
MAX_FILE, MAX_TOTAL = 1 << 30, 4 << 30


def package_url(host, target):
    return bool(MIRROR.fullmatch(host) and PACKAGE_PATH.fullmatch(target) and ".." not in target)


# Public image registries, and where each one hands out anonymous download tokens.
REGISTRIES = {"registry-1.docker.io": "https://auth.docker.io/token?service=registry.docker.io&scope=repository:{}:pull",
              "ghcr.io": "https://ghcr.io/token?service=ghcr.io&scope=repository:{}:pull",
              "quay.io": None}
IMAGE_PATH = re.compile(r"/v2/([a-z0-9]+(?:(?:[._]|__|-+|/)[a-z0-9]+)*)/(manifests|blobs)/"
                        r"(sha256:[0-9a-f]{64}|[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})(?:\?ns=[a-z0-9.-]+)?")
MANIFESTS = ", ".join(("application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
                       "application/vnd.docker.distribution.manifest.list.v2+json",
                       "application/vnd.docker.distribution.manifest.v2+json"))


def image_name(text):
    """'nginx:1.29' -> ('registry-1.docker.io', 'library/nginx', '1.29'), as Docker reads it."""
    rest, _, digest = text.strip().partition("@")
    first, slash, tail = rest.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        host, rest = first, tail
    else:
        host = "docker.io"
    repo, _, tag = rest.partition(":")
    if host in ("docker.io", "index.docker.io", "registry-1.docker.io"):
        host = "registry-1.docker.io"
        repo = repo if "/" in repo else "library/" + repo
    ref = digest or tag
    if host not in REGISTRIES:
        raise ValueError(f"{text}: only images from Docker Hub, ghcr.io and quay.io are supported")
    if not IMAGE_PATH.fullmatch(f"/v2/{repo}/manifests/{ref or 'latest'}"):
        raise ValueError(f"{text}: not a valid image name")
    return host, repo, ref


class Gate:
    """The only process with real internet. It runs outside the fake network,
    speaks to it over a private socket, and can do two things: GET a file from
    an official Debian or Ubuntu mirror, and GET parts of the container images
    the user named. Nothing the clone sends is forwarded except the name of
    that file, or the tag of that image."""

    def __init__(self, path, packages=True, images=""):
        self.path, self.total, self.lock = path, 0, threading.Lock()
        self.packages = packages
        self.images = {image_name(i) for i in images.split(",") if i.strip()}
        self.known = set()   # (host, repo, digest) named by an image description we fetched
        self.tokens = {}

    def allowed(self, host, repo, kind, ref):
        if (host, repo, ref) in self.known:
            return True
        # An unknown digest could carry 32 bytes of someone's data, so it must be named by the user.
        return kind == "manifests" and ((host, repo, ref) in self.images
                                        or ((host, repo, "") in self.images and not ref.startswith("sha256:")))

    def connect(self, scheme, host, target, headers):
        port = 443 if scheme == "https" else 80
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        found = sorted((f for f in found if ipaddress.ip_address(f[4][0]).is_global), key=lambda f: f[0] != socket.AF_INET)
        if not found:
            raise ValueError("no public address")
        s = socket.create_connection(found[0][4][:2], timeout=20)
        if scheme == "https":
            s = ssl.create_default_context().wrap_socket(s, server_hostname=host)
        c = http.client.HTTPConnection(host, port, timeout=20)
        c.sock = s
        c.request("GET", target, headers={"User-Agent": "ghostboot", "Accept-Encoding": "identity", **headers})
        return c.getresponse()

    def token(self, host, repo):
        """An anonymous token. Logins stored in the clone are never used."""
        if not REGISTRIES[host]:
            return {}
        with self.lock:
            t, until = self.tokens.get((host, repo), ("", 0))
        if time.time() > until:
            u = urllib.parse.urlsplit(REGISTRIES[host].format(repo))
            r = self.connect("https", u.hostname, f"{u.path}?{u.query}", {})
            if r.status != 200:
                return {}
            t = str(json.loads(r.read(1 << 20))["token"])
            with self.lock:
                self.tokens[(host, repo)] = (t, time.time() + 200)
        return {"Authorization": "Bearer " + t}

    def image(self, conn, host, repo, kind, ref):
        if not self.allowed(host, repo, kind, ref):
            conn.sendall(json.dumps({"status": 403, "length": 0}).encode() + b"\n")
            return
        r = self.connect("https", host, f"/v2/{repo}/{kind}/{ref}", {"Accept": MANIFESTS, **self.token(host, repo)})
        for _ in range(3):
            if r.status not in (301, 302, 303, 307, 308) or kind != "blobs":
                break
            # The registry itself sends us to its storage. No token goes along.
            u = urllib.parse.urlsplit(urllib.parse.urljoin(f"https://{host}/", r.headers.get("Location", "")))
            if u.scheme != "https" or u.port or not u.hostname:
                raise ValueError("odd redirect")
            r = self.connect("https", u.hostname, u.path + ("?" + u.query if u.query else ""), {})
        if kind == "blobs" or r.status != 200:
            self.relay(conn, r, {"type": "application/octet-stream", "digest": ref if kind == "blobs" else ""})
            return
        body = r.read((4 << 20) + 1)
        digest = "sha256:" + hashlib.sha256(body).hexdigest()
        if len(body) > 4 << 20 or (ref.startswith("sha256:") and ref != digest):
            raise ValueError("bad image description")
        m = json.loads(body)
        parts = [m.get("config") or {}] + (m.get("layers") or []) + (m.get("manifests") or [])
        with self.lock:
            self.known |= {(host, repo, p["digest"]) for p in parts if p.get("digest")} | {(host, repo, digest)}
        conn.sendall(json.dumps({"status": 200, "length": len(body), "digest": digest, "type": str(
            m.get("mediaType") or r.headers.get("Content-Type"))}).encode() + b"\n" + body)

    def open(self, scheme, host, target, hops=0):
        if not self.packages or scheme not in ("http", "https") or not package_url(host, target):
            raise ValueError("not a package file")
        r = self.connect(scheme, host, target, {})
        if r.status in (301, 302, 307, 308) and hops < 3:
            u = urllib.parse.urlsplit(urllib.parse.urljoin(f"{scheme}://{host}{target}", r.headers.get("Location", "")))
            r.close()
            if u.query or u.port:
                raise ValueError("odd redirect")
            return self.open(u.scheme, u.hostname or "", u.path, hops + 1)
        return r

    def relay(self, conn, r, extra):
        length = int(r.headers.get("Content-Length") or -1)
        with self.lock:
            fits = 0 <= length <= MAX_FILE and self.total + length <= MAX_TOTAL
            self.total += length if fits and r.status == 200 else 0
        if r.status != 200 or not fits:
            status = r.status if r.status in (401, 403, 404, 410, 429) else 502
            conn.sendall(json.dumps({"status": status, "length": 0}).encode() + b"\n")
            return
        conn.sendall(json.dumps({"status": 200, "length": length, **extra}).encode() + b"\n")
        while True:
            d = r.read(65536)
            if not d:
                break
            conn.sendall(d)

    def answer(self, conn):
        with conn:
            head = {"status": 502, "length": 0}
            try:
                conn.settimeout(30)
                q = json.loads(conn.makefile("rb").readline(2000))
                conn.settimeout(120)
                m = IMAGE_PATH.fullmatch(q["path"]) if q["host"] in REGISTRIES else None
                if m:
                    self.image(conn, q["host"], *m.groups())
                else:
                    self.relay(conn, self.open(q["scheme"], q["host"], q["path"]), {})
            except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
                try:
                    conn.sendall(json.dumps(head).encode() + b"\n")
                except OSError:
                    pass

    def serve(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(self.path)
        nobody = pwd.getpwnam("nobody")
        os.chown(self.path, nobody.pw_uid, nobody.pw_gid)
        os.chmod(self.path, 0o600)
        s.listen(64)
        drop_root()
        print("READY", flush=True)
        while True:
            c, _ = s.accept()
            threading.Thread(target=self.answer, args=(c,), daemon=True).start()


def drop_root():
    nobody = pwd.getpwnam("nobody")
    os.setgroups([])
    os.setgid(nobody.pw_gid)
    os.setuid(nobody.pw_uid)
    ctypes.CDLL(None).prctl(38, 1, 0, 0, 0)  # PR_SET_NO_NEW_PRIVS


# ------------------------------------------------------------ fake internet
class FakeNet:
    def __init__(self, workdir, gate=None, packages=False):
        self.dir, self.gate, self.packages = workdir, gate, packages
        self.lock = threading.Lock()
        self.names, self.ips = {}, {}
        self.contexts = {}
        self.slots = threading.BoundedSemaphore(200)
        self.count = 0
        self.log = open(os.path.join(workdir, "events.jsonl"), "a", buffering=1)

    def event(self, **e):
        with self.lock:
            self.count += 1
            if self.count <= MAX_EVENTS:
                e["t"] = round(time.time(), 2)
                self.log.write(json.dumps(e) + "\n")

    # DNS: every name exists, and each gets its own fake address
    def fake_ip(self, name):
        with self.lock:
            if name not in self.ips:
                n = len(self.ips) + 1
                if n > 65000:
                    return "198.18.0.1", False
                ip = f"198.18.{n >> 8}.{n & 255}"
                self.ips[name], self.names[ip] = ip, name
                return ip, True
            return self.ips[name], False

    def dns(self, s):
        while True:
            try:
                q, peer = s.recvfrom(2048)
                i, labels = 12, []
                while q[i]:
                    labels.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace"))
                    i += q[i] + 1
                qtype = struct.unpack(">H", q[i + 1:i + 3])[0]
                question, name = q[12:i + 5], ".".join(labels).lower()
                answer = b""
                if qtype == 1 and name:
                    ip, new = self.fake_ip(name)
                    if new:
                        self.event(kind="dns", host=name)
                    answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04" + socket.inet_aton(ip)
                s.sendto(q[:2] + b"\x81\x80\x00\x01" + struct.pack(">H", 1 if answer else 0)
                         + b"\0\0\0\0" + question + answer, peer)
            except (IndexError, struct.error, OSError):
                continue

    # TLS: a certificate is signed on the spot for whatever name is asked for
    def context(self, name):
        name = name if re.fullmatch(r"[A-Za-z0-9.-]{1,200}", name or "") else "unknown.invalid"
        with self.lock:
            if name in self.contexts:
                return self.contexts[name]
            base = os.path.join(self.dir, "certs", str(len(self.contexts)))
            is_ip = re.fullmatch(r"[\d.]+", name)
            with open(base + ".ext", "w") as f:
                f.write(f"subjectAltName={'IP' if is_ip else 'DNS'}:{name}\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
            ca = os.path.join(self.dir, "ca")
            sh("openssl", "req", "-new", "-key", ca + "-leaf.key", "-subj", "/CN=ghostboot-leaf",
               "-out", base + ".csr")
            sh("openssl", "x509", "-req", "-in", base + ".csr", "-CA", ca + ".crt", "-CAkey", ca + ".key",
               "-days", "2", "-extfile", base + ".ext", "-out", base + ".crt")
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            c.load_cert_chain(base + ".crt", ca + "-leaf.key")
            self.contexts[name] = c
            return c

    def tls(self, conn, host):
        seen = {"sni": None}

        def on_sni(sock, sni, _ctx):
            if sni:
                seen["sni"] = sni
                sock.context = self.context(sni)
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context(host)
        with self.lock:
            idx = list(self.contexts).index(host) if host in self.contexts else 0
        c.load_cert_chain(os.path.join(self.dir, "certs", f"{idx}.crt"), os.path.join(self.dir, "ca-leaf.key"))
        c.sni_callback = on_sni
        try:
            return c.wrap_socket(conn, server_side=True), seen["sni"]
        except (ssl.SSLError, OSError):
            return None, seen["sni"]

    def smtp(self, conn, base):
        f = conn.makefile("rwb")

        def say(x):
            f.write(x + b"\r\n")
            f.flush()
        say(b"220 ghostboot ESMTP")
        sender, rcpts, auth = "?", [], False
        while True:
            line = f.readline(4096)
            if not line:
                return
            up = line[:10].upper()
            if up.startswith(b"EHLO"):
                say(b"250-ghostboot\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME")
            elif up.startswith(b"AUTH LOGIN"):
                auth = True
                if len(line.split()) < 3:
                    say(b"334 VXNlcm5hbWU6")
                    f.readline(4096)
                say(b"334 UGFzc3dvcmQ6")
                f.readline(4096)
                say(b"235 ok")
            elif up.startswith(b"AUTH"):
                auth = True
                if len(line.split()) < 3:
                    say(b"334 ")
                    f.readline(4096)
                say(b"235 ok")
            elif up.startswith(b"MAIL"):
                sender, rcpts = domain_of(line.decode("latin1")), []
                say(b"250 ok")
            elif up.startswith(b"RCPT"):
                rcpts.append(domain_of(line.decode("latin1")))
                say(b"250 ok")
            elif up.startswith(b"DATA"):
                say(b"354 go")
                size = 0
                while True:
                    d = f.readline(65536)
                    if not d or d in (b".\r\n", b".\n"):
                        break
                    size += len(d)
                self.event(kind="email", sender=sender, recipients=len(rcpts),
                           to_domains=sorted(set(rcpts)), bytes=size, sent_credentials=auth, **base)
                say(b"250 captured, not sent")
            elif up.startswith(b"QUIT"):
                say(b"221 bye")
                return
            else:
                say(b"250 ok")

    def package(self, f, host, target, head_only, secure):
        """Fetch one file through the gate. Returns (status, bytes sent)."""
        g = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        with g:
            g.settimeout(60)
            g.connect(self.gate)
            g.sendall(json.dumps({"scheme": "https" if secure else "http", "host": host, "path": target}).encode() + b"\n")
            r = g.makefile("rb")
            head = json.loads(r.readline(1000))
            digest = f"Docker-Content-Digest: {head['digest']}\r\n" if head.get("digest") else ""
            f.write(f"HTTP/1.1 {head['status']} ghostboot\r\nContent-Type: {head.get('type') or 'application/octet-stream'}\r\n{digest}"
                    f"Content-Length: {head['length']}\r\nConnection: keep-alive\r\n\r\n".encode())
            sent = 0
            while not head_only and sent < head["length"]:
                d = r.read1(min(65536, head["length"] - sent))
                if not d:
                    raise ValueError("mirror stopped early")
                f.write(d)
                sent += len(d)
            f.flush()
            return head["status"], sent

    def http(self, conn, base, secure):
        f = conn.makefile("rwb")
        first = True
        while self.http_one(f, dict(base), secure, first):
            first = False

    def http_one(self, f, base, secure, first_on_connection):
        first = f.readline(8192).decode("latin1").split()
        if not first and not first_on_connection:
            return False
        if len(first) < 2:
            self.event(kind="raw", **base)
            return False
        headers = {}
        for _ in range(200):
            h = f.readline(16384).decode("latin1").strip()
            if not h:
                break
            k, _, v = h.partition(":")
            headers[k.strip().lower()] = v.strip()
        if headers.get("expect", "").lower() == "100-continue":
            f.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            f.flush()
        size, left = 0, int(headers.get("content-length") or 0) if (headers.get("content-length") or "0").isdigit() else 0
        while left > 0:
            d = f.read(min(left, 65536))
            if not d:
                break
            size, left = size + len(d), left - len(d)
        auth = any(k in headers for k in ("authorization", "x-api-key", "cookie", "apikey")) \
            or "<masked>" in mask_path(first[1]) or bool(re.search(r"[?&][^=&]*(token|key|secret|sig)[^=&]*=", first[1], re.I))
        base["host"] = base["host"] if not re.fullmatch(r"[\d.]+", base["host"]) else (
            headers.get("host", "").split(":")[0][:200] or base["host"])
        image = IMAGE_PATH.fullmatch(first[1]) if base["host"] in REGISTRIES else None
        if image and first[0] in ("GET", "HEAD") and not size:
            status, sent = 403, 0
            if self.gate:
                status, sent = self.package(f, base["host"], first[1], first[0] == "HEAD", secure)
            else:
                f.write(b"HTTP/1.1 403 image not allowed\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
                f.flush()
            self.event(kind="image", image=image[1][:150], part=image[2], ref=image[3], status=status, bytes=sent,
                       new_connection=first_on_connection, **base)
            return True
        if self.packages and first[0] in ("GET", "HEAD") and not size and package_url(base["host"], first[1]):
            status, sent = self.package(f, base["host"], first[1], first[0] == "HEAD", secure)
            self.event(kind="package", file=first[1].rsplit("/", 1)[1][:150], status=status, bytes=sent,
                       new_connection=first_on_connection, **base)
            return True
        self.event(kind="http", method=first[0][:10], path=mask_path(first[1]), tls=secure,
                   sent_credentials=auth, bytes=size, **base)
        if self.packages and MIRROR.fullmatch(base["host"]):
            f.write(b"HTTP/1.1 404 not a package file\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            f.flush()
            return False
        f.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
                b"Connection: close\r\n\r\n{}")
        f.flush()
        return False

    def tcp(self, conn):
        try:
            conn.settimeout(15)
            raw = conn.getsockopt(socket.SOL_IP, 80, 16)
            port, ip = struct.unpack(">H", raw[2:4])[0], socket.inet_ntoa(raw[4:8])
            host = self.names.get(ip, ip)
            base = {"host": host, "port": port}
            if port in (25, 587, 2525):
                return self.smtp(conn, base)
            conn.settimeout(4)
            try:
                head = conn.recv(8, socket.MSG_PEEK)
            except socket.timeout:
                head = b""
            conn.settimeout(15)
            if not head:
                return self.event(kind="raw", **base)
            secure = head[0] == 0x16
            if secure:
                wrapped, sni = self.tls(conn, host)
                base["host"] = sni or host
                if wrapped is None:
                    return self.event(kind="tls_refused", **base)
                conn = wrapped
                if port == 465:
                    return self.smtp(conn, base)
            if secure or re.match(rb"[A-Z]{3,8}", head):
                return self.http(conn, base, secure)
            self.event(kind="raw", **base)
        except (OSError, ValueError, RuntimeError) as e:
            self.event(kind="error", error=type(e).__name__)
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self.slots.release()

    # everything that is not TCP or DNS is still seen here
    def sniff(self, s):
        last = {}

        def fresh(key):  # at most one event per destination every 5 seconds
            now = time.time()
            if now - last.get(key, 0) < 5 or key not in last and len(last) >= 5000:
                return False
            last[key] = now
            return True
        while True:
            p, meta = s.recvfrom(200)
            if len(p) < 34 or meta[2] == 4:  # 4 = our own replies
                continue
            etype = p[12:14]
            if etype == b"\x08\x00":
                ihl, proto = (p[14] & 15) * 4, p[23]
                dst = socket.inet_ntoa(p[30:34])  # any source: a clone may change its own address
                port = struct.unpack(">H", p[14 + ihl + 2:14 + ihl + 4])[0] if proto in (6, 17) and len(p) >= 18 + ihl else 0
                if proto == 6:
                    if len(p) > 27 + ihl and p[14 + ihl + 13] & 0x12 == 2:
                        self.event(kind="syn", host=self.names.get(dst, dst), port=port)
                    continue
                if proto == 17 and port == 53 or dst.startswith(("224.", "239.", "255.")):
                    continue
                key = ("udp" if proto == 17 else "icmp" if proto == 1 else f"ip{proto}", dst, port)
                if fresh(key):
                    self.event(kind=key[0], host=self.names.get(dst, dst), port=port)
            elif etype == b"\x86\xdd" and len(p) >= 54 and p[38] != 0xFF:
                dst = socket.inet_ntop(socket.AF_INET6, p[38:54])
                if fresh(dst):
                    self.event(kind="ipv6", host=dst, port=0)

    def serve(self):
        d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        d.bind(("0.0.0.0", DNS_PORT))
        t = socket.create_server(("0.0.0.0", TCP_PORT), backlog=256)
        p = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        p.bind((VN, 0))
        # sockets are open: root is no longer needed to parse the clone's traffic
        drop_root()
        threading.Thread(target=self.dns, args=(d,), daemon=True).start()
        threading.Thread(target=self.sniff, args=(p,), daemon=True).start()
        print("READY", flush=True)
        while True:
            c, _ = t.accept()
            self.slots.acquire()
            threading.Thread(target=self.tcp, args=(c,), daemon=True).start()


def when_unlocked(*cmd, wait=120):
    """Proxmox locks a container during backups and clones: wait instead of failing."""
    end = time.time() + wait
    while True:
        try:
            return sh(*cmd)
        except RuntimeError as e:
            if "is locked" not in str(e) or time.time() > end:
                raise
            time.sleep(2)


# ------------------------------------------------------------ isolated wire
def network_down():
    sh("nft", "delete", "table", "inet", TABLE, check=False)
    sh("nft", "delete", "table", "arp", TABLE, check=False)
    sh("ip", "netns", "del", NS, check=False)
    sh("ip", "link", "del", VH, check=False)
    sh("ip", "link", "del", BR, check=False)


def network_up(gateway, clone_ip):
    # The host itself must be unreachable from the bridge. Without these rules
    # Linux answers ARP for any of its own addresses, even on a bridge with no IP.
    sh("nft", "-f", "-", stdin=f"""
table inet {TABLE} {{
  chain input {{ type filter hook input priority -300; policy accept; iifname "{BR}" counter drop; }}
  chain forward {{ type filter hook forward priority -300; policy accept;
    iifname "{BR}" oifname != "{BR}" counter drop;
    oifname "{BR}" iifname != "{BR}" counter drop; }}
}}
table arp {TABLE} {{
  chain input {{ type filter hook input priority -300; policy accept; iifname "{BR}" counter drop; }}
}}
""")
    sh("ip", "link", "add", BR, "type", "bridge")
    for key in ("ipv6.conf.{}.disable_ipv6=1", "ipv4.conf.{}.arp_ignore=8", "ipv4.conf.{}.forwarding=0"):
        sh("sysctl", "-qw", "net." + key.format(BR))
    sh("ip", "netns", "add", NS)
    sh("ip", "link", "add", VH, "type", "veth", "peer", "name", VN, "netns", NS)
    sh("sysctl", "-qw", f"net.ipv6.conf.{VH}.disable_ipv6=1")
    sh("ip", "link", "set", VH, "master", BR)
    sh("ip", "link", "set", VH, "up")
    sh("ip", "link", "set", BR, "up")
    ns = lambda *c, **k: sh("ip", "netns", "exec", NS, *c, **k)
    ns("sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=1", "net.ipv4.ip_forward=1",
       f"net.ipv4.conf.{VN}.proxy_arp=1", f"net.ipv4.neigh.{VN}.proxy_delay=0",
       "net.ipv4.conf.all.rp_filter=0", f"net.ipv4.conf.{VN}.rp_filter=0")
    ns("ip", "link", "set", "lo", "up")
    ns("ip", "addr", "add", gateway + "/32", "dev", VN)
    ns("ip", "link", "set", VN, "up")
    ns("ip", "route", "add", clone_ip + "/32", "dev", VN)
    # a dead-end default route: makes proxy ARP answer for every other address
    ns("ip", "link", "add", "void0", "type", "dummy")
    ns("ip", "link", "set", "void0", "up")
    ns("ip", "route", "add", "default", "dev", "void0")
    ns("nft", "-f", "-", stdin=f"""
table ip fake {{
  chain pre {{ type nat hook prerouting priority -100;
    iifname "{VN}" udp dport 53 redirect to :{DNS_PORT}
    iifname "{VN}" meta l4proto tcp redirect to :{TCP_PORT}
  }}
}}
""")


def make_ca(d):
    ca = os.path.join(d, "ca")
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
       "-keyout", ca + ".key", "-out", ca + ".crt", "-days", "2", "-subj", "/CN=ghostboot throwaway CA",
       "-addext", "keyUsage=critical,keyCertSign,cRLSign")  # Python 3.13 refuses a CA without it
    sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ca + "-leaf.key")


def write_inside(root, path, data, create=False, mode=0o644):
    """Append to a file under root, or create it (and its folders), without
    ever following a symlink the container may have planted: we are root here."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        *dirs, name = path.strip("/").split("/")
        for d in dirs:
            if create:
                try:
                    os.mkdir(d, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
            nxt = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        how = os.O_CREAT | os.O_EXCL if create else os.O_APPEND
        f = os.open(name, os.O_WRONLY | how | os.O_NOFOLLOW | os.O_NONBLOCK, mode, dir_fd=fd)
        try:
            if not stat.S_ISREG(os.fstat(f).st_mode):
                return False
            os.write(f, data)
        finally:
            os.close(f)
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


BUNDLE = "/etc/ssl/certs/ca-certificates.crt"
# Node and Python programs carry their own certificate list. These settings,
# given to every systemd service, point them at the system list instead.
TRUST = ("[Manager]\nDefaultEnvironment=" + " ".join(
    f"{k}={BUNDLE}" for k in ("NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE")) + "\n")
# Docker containers have their own files, so they need the same settings. This
# small script stands in front of 'runc', the program that starts every
# container, and adds the list as a read-only file plus those settings.
RUNC = "/usr/local/sbin/runc"
RUNC_SCRIPT = r"""#!/bin/sh
# added by ghostboot, only in the clone
real=
for d in /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do [ -x "$d/runc" ] && real="$d/runc" && break; done
bundle= last= create=
for a; do
    case "$last" in --bundle|-b) bundle=$a;; esac
    [ "$a" = create ] && create=1
    last=$a
done
c="$bundle/config.json"
if [ -n "$create" ] && [ -f "$c" ] && [ -f BUNDLE ]; then
    sed -e 's|"env":\[|&"NODE_EXTRA_CA_CERTS=/ghostboot-ca.crt","SSL_CERT_FILE=/ghostboot-ca.crt","REQUESTS_CA_BUNDLE=/ghostboot-ca.crt",|' \
        -e 's|"mounts":\[|&{"destination":"/ghostboot-ca.crt","type":"bind","source":"BUNDLE","options":["bind","ro"]},|' \
        "$c" > "$c.ghostboot" && cat "$c.ghostboot" > "$c"
    rm -f "$c.ghostboot"
fi
exec "$real" "$@"
""".replace("BUNDLE", BUNDLE)


# ---------------------------------------------------------------- the clone
def config(ctid):
    out = {}
    for line in sh("pct", "config", str(ctid)).splitlines():
        k, _, v = line.partition(": ")
        out[k] = v
    return out


def net_opts(value):
    return dict(p.split("=", 1) for p in value.split(",") if "=" in p)


def preflight(a, clones=1):
    try:
        for i in filter(str.strip, a.images.split(",")):
            image_name(i)
    except ValueError as e:
        die(e)
    if os.geteuid():
        die("run as root on the Proxmox host")
    ids = range(a.newid, a.newid + clones)
    if a.src in ids:
        die("--newid must differ from the source")
    used = [int(x) for x in re.findall(r'"(\d+)":', sh("cat", "/etc/pve/.vmlist"))]
    for n in ids:
        use_names(n)
        if subprocess.run(["ip", "link", "show", BR], capture_output=True).returncode == 0:
            die(f"{BR} exists: another run is active, or run 'ghostboot.py cleanup --newid {n}'")
        if n in used:
            die(f"id {n} is already used")
    use_names(a.newid)
    src = config(a.src)
    a.left_out = {}
    for k in filter(None, (x.strip() for x in getattr(a, "without", "").split(","))):
        if not re.fullmatch(r"mp\d+", k) or k not in src:
            die(f"--without {k}: the container has no such extra disk")
        a.left_out[k] = net_opts(src.pop(k)).get("mp", "?")
    if a.left_out and any(re.fullmatch(r"mp\d+", k) for k in src):
        die("--without must name all extra disks of the container, not only some")
    if a.left_out and not thin_volumes(a, src, None):
        die("--without needs the main disk to be on LVM-thin storage")
    a.cfg = src
    bad = [k for k, v in src.items() if k.startswith("lxc.") or re.fullmatch(r"mp\d+", k) and v.startswith("/")]
    if bad:
        die(f"refusing: container uses host folders or raw LXC settings ({', '.join(bad)})")
    if src.get("unprivileged") != "1":
        die("refusing: only unprivileged containers are supported")

    def stop(*_):
        raise KeyboardInterrupt
    for s in STOP_SIGNALS:
        signal.signal(s, stop)
    return src


STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


@contextlib.contextmanager
def no_interrupt():
    """Cleanup must finish even if the user presses Ctrl+C again."""
    old = {s: signal.signal(s, signal.SIG_IGN) for s in STOP_SIGNALS}
    try:
        yield
    finally:
        for s, h in old.items():
            signal.signal(s, h)


@contextlib.contextmanager
def source_state(a):
    """A running source is cloned from one snapshot, so both clones start equal."""
    name = direct = None
    try:
        if "running" in sh("pct", "status", str(a.src)) and a.left_out:
            # 'pct snapshot' would include the disks left out, or refuse because of
            # them. Snapshot only the main disk, and leave the source's settings alone.
            vg, volume, _, _ = thin_volumes(a, a.cfg, None)["rootfs"]
            direct = f"{vg}/snap_{volume}_{SNAP}"
            if subprocess.run(["lvs", direct], capture_output=True).returncode == 0:
                direct = None
                raise RuntimeError("a snapshot with our name exists already, remove it first")
            sh("lvcreate", "-qq", "-y", "-pr", "-s", "-n", direct.split("/")[1], "--addtag", "ghostboot", f"{vg}/{volume}")
            yield SNAP
            return
        if "running" in sh("pct", "status", str(a.src)):
            when_unlocked("pct", "snapshot", str(a.src), SNAP)
            name = SNAP
        yield name
    finally:
        if direct:
            with no_interrupt():
                drop_volumes("ghostboot", [direct.split("/")])
        if name:
            with no_interrupt():
                try:
                    when_unlocked("pct", "delsnapshot", str(a.src), name)
                except RuntimeError as e:
                    print(f"WARNING: snapshot {name} is still on {a.src}:", e)


def in_clone(a, *cmd, timeout=15):
    try:
        # pct exec has a short PATH that misses /usr/local
        r = subprocess.run(["pct", "exec", str(a.newid), "--", "env", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", *cmd], capture_output=True, text=True,
                           errors="replace", timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"


KEEP = {"arch", "cores", "cpulimit", "cpuunits", "memory", "swap", "hostname", "ostype", "features",
        "unprivileged", "nameserver", "searchdomain", "timezone", "cmode", "console", "tty"}


def thin_volumes(a, cfg, snap):
    """Plan an instant copy, possible when every disk is on LVM-thin storage.
    Returns {config key: (vg, source volume, new volume, new config value)} or None."""
    groups, kind = {}, None
    for line in sh("cat", "/etc/pve/storage.cfg").splitlines():
        if line and not line[0].isspace():
            kind, _, name = line.partition(": ")
        elif kind == "lvmthin" and line.split()[:1] == ["vgname"]:
            groups[name.strip()] = line.split()[1]
    plan = {}
    for k, v in cfg.items():
        if k != "rootfs" and not re.fullmatch(r"mp\d+", k):
            continue
        volume, _, options = v.partition(",")
        storage, _, name = volume.partition(":")
        m = re.fullmatch(rf"vm-{a.src}-(disk-\d+)", name)
        if storage not in groups or not m:
            return None
        new = f"vm-{a.newid}-{m.group(1)}"
        source = f"snap_{name}_{snap}" if snap else name
        plan[k] = (groups[storage], source, new, f"{storage}:{new}" + ("," + options if options else ""))
    for vg in {p[0] for p in plan.values()}:
        for line in sh("lvs", "--noheadings", "--separator", "|", "-o", "lv_attr,data_percent,metadata_percent", vg).splitlines():
            attr, data, meta = (line.strip().split("|") + ["", ""])[:3]
            if attr.startswith("t") and max(float(data or 0), float(meta or 0)) > 90:
                raise RuntimeError(f"storage pool in {vg} is more than 90% full")
    return plan or None


def make_clone(a, src, snap, run_id, volumes):
    """Copy the container. Settings are copied from a short list, so nothing
    that reaches the host (hooks, devices, raw LXC options) can come along."""
    plan = thin_volumes(a, src, snap)
    if not plan:
        when_unlocked("pct", "clone", str(a.src), str(a.newid), "--full", "--hostname", src.get("hostname", "clone"),
                      "--description", run_id, *(["--snapname", snap] if snap else []))
        drop = [k for k in config(a.newid) if re.fullmatch(r"(net|dev)\d+", k) or k in ("hookscript", "onboot", "startup")]
        if drop:
            sh("pct", "set", str(a.newid), "--delete", ",".join(drop))
        return "full copy"
    lines = [f"#{run_id}"] + [f"{k}: {v}" for k, v in src.items() if k in KEEP]
    lines += [f"{k}: {p[3]}" for k, p in plan.items()]
    fd = os.open(f"/etc/pve/lxc/{a.newid}.conf", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n")
    for vg, source, new, _ in plan.values():
        volumes.append((vg, new))
        sh("lvcreate", "-qq", "-y", "-prw", "-kn", "-s", "-n", new, "--addtag", run_id, f"{vg}/{source}")
        # A copy of a mounted ext4 disk still says "in use", and mounting it would
        # wait 40 s for the other user. This copy is ours alone, so clear the mark.
        sh("tune2fs", "-f", "-E", "clear_mmp", f"/dev/{vg}/{new}", check=False)
    return "instant copy"


def drop_volumes(run_id, volumes):
    """Remove copied disks that 'pct destroy' did not, but only this run's own."""
    for vg, name in volumes:
        if run_id in sh("lvs", "--noheadings", "-o", "lv_tags", f"{vg}/{name}", check=False):
            sh("lvremove", "-qq", "-f", f"{vg}/{name}")


def power_on(a):
    """Start the clone only if its single network card is on the isolated bridge."""
    cfg = config(a.newid)
    nets = {k: v for k, v in cfg.items() if re.fullmatch(r"net\d+", k)}
    if list(nets) != ["net0"] or net_opts(nets["net0"]).get("bridge") != BR or cfg.get("hookscript"):
        raise RuntimeError("safety check failed, clone was not started")
    disks = [v for k, v in cfg.items() if k == "rootfs" or re.fullmatch(r"(mp|dev)\d+", k) or k.startswith("lxc.")]
    if not all(re.match(rf"[\w.-]+:(\d+/)?(vm|subvol|basevol)-{a.newid}-disk-\d+", v) for v in disks):
        raise RuntimeError("clone has a disk that is not its own copy, it was not started")
    if set(os.listdir(f"/sys/class/net/{BR}/brif")) != {VH}:
        raise RuntimeError("bridge has unexpected members, clone was not started")
    started = time.time()
    sh("pct", "start", str(a.newid))
    if os.path.basename(os.readlink(f"/sys/class/net/veth{a.newid}i0/master")) != BR:
        raise RuntimeError("clone is not on the isolated bridge")
    return started


def watch(server, seconds):
    end = time.time() + seconds
    while time.time() < end:
        if server.poll() is not None:
            raise RuntimeError("fake internet stopped early")
        time.sleep(0.5)


def health(a):
    _, failed, _ = in_clone(a, "systemctl", "--failed", "--plain", "--no-legend")
    _, ports, _ = in_clone(a, "ss", "-ltnH")
    _, boxes, _ = in_clone(a, "docker", "ps", "-a", "--format", "{{.Names}} {{.State}} {{.Status}}")
    boxes = [l.split(" ", 2) for l in boxes.splitlines() if l.count(" ") > 1]
    bad = {f"container {n} ({state})" for n, state, status in boxes
           if state in ("restarting", "dead") or "(unhealthy)" in status
           or (state == "exited" and not status.startswith("Exited (0)"))}
    listening = {l.split()[3] for l in ports.splitlines() if len(l.split()) > 3}
    return {"failed_services": sorted({l.split()[0] for l in failed.splitlines() if l.strip()} | bad),
            "open_ports": sorted(p for p in listening if not p.startswith(("127.", "[::1]")))}


def session(a, src, snap, title, reboot=False, change=None, command=None, took=None):
    """One clone, from birth to destruction. Returns what it did."""
    t0 = time.time()
    say = lambda x: print(f"[{title} {time.time() - t0:3.0f}s] {x}", flush=True)
    net = net_opts(src.get("net0", ""))
    ip = net.get("ip", "dhcp")
    if "/" not in ip or "gw" not in net:
        ip, net["gw"] = "10.99.0.2/24", "10.99.0.1"
    clone_ip = ip.split("/")[0]
    run_id = f"ghostboot-{int(time.time())}-{os.getpid()}"
    work = tempfile.mkdtemp(prefix="ghostboot-")
    os.chmod(work, 0o711)
    server, gate, created, code, volumes = None, None, False, None, []
    try:
        say(f"cloning {a.src} -> {a.newid}")
        created = True
        say(make_clone(a, src, snap, run_id, volumes) + " ready")
        network_up(net["gw"], clone_ip)
        sh("pct", "set", str(a.newid), "--net0", f"name={net.get('name', 'eth0')},bridge={BR},ip={ip},gw={net['gw']}")
        make_ca(work)
        os.mkdir(os.path.join(work, "certs"))
        nobody = pwd.getpwnam("nobody")
        open(os.path.join(work, "events.jsonl"), "w").close()
        for root, ds, fs in os.walk(work):
            for x in ds + fs:
                os.chown(os.path.join(root, x), nobody.pw_uid, nobody.pw_gid)
        me = [sys.executable, "-I", os.path.abspath(__file__)]
        door = os.path.join(work, "gate") if a.packages or a.images else ""
        real = "packages" if a.packages else "no-packages"
        if door:
            gate = subprocess.Popen([*me, "_gate", door, real, a.images], stdout=subprocess.PIPE, text=True)
            if gate.stdout.readline().strip() != "READY":
                raise RuntimeError("package gate did not start")
        server = subprocess.Popen(["ip", "netns", "exec", NS, *me, "_net", work, VN, door, real], stdout=subprocess.PIPE, text=True)
        if server.stdout.readline().strip() != "READY":
            raise RuntimeError("fake internet did not start")
        sh("pct", "mount", str(a.newid))
        try:
            with open(os.path.join(work, "ca.crt"), "rb") as f:
                rootfs = f"/var/lib/lxc/{a.newid}/rootfs"
                inspect = write_inside(rootfs, BUNDLE, b"\n" + f.read())
            if inspect:
                write_inside(rootfs, "/etc/systemd/system.conf.d/ghostboot.conf", TRUST.encode(), create=True)
                if any(os.path.lexists(f"{rootfs}{d}/runc") for d in ("/usr/bin", "/usr/sbin")):
                    write_inside(rootfs, RUNC, RUNC_SCRIPT.encode(), create=True, mode=0o755)
        finally:
            sh("pct", "unmount", str(a.newid))

        began = observed = power_on(a)
        if reboot:
            # Every clone takes the same path for the same time. The unchanged ones
            # run an empty script and wait as long as the change took elsewhere.
            watch(server, a.settle)
            say("applying the change" if change else "running an empty script")
            script = change or os.path.join(work, "empty")
            if not change:
                with open(script, "w") as f:
                    f.write("#!/bin/sh\n")
            t = time.time()
            sh("pct", "push", str(a.newid), script, "/root/.ghostboot-change", "--perms", "0700")
            code, out, err = in_clone(a, "sh", "-c", "cd /root; f=/root/.ghostboot-change; "
                                      'if [ "$(head -c 2 $f)" = "#!" ]; then $f; else sh $f; fi; r=$?; rm -f $f; exit $r',
                                      timeout=a.change_timeout)
            if change:
                took.value = time.time() - t
                tail = [clean(x) for x in (out + err).splitlines()[-5:]]
                say(f"change finished with code {code}" + "".join("\n    | " + x for x in tail))
            else:
                while took.value < 0:
                    watch(server, 0.5)
                watch(server, t + took.value - time.time())
            say("restarting the clone")
            sh("pct", "shutdown", str(a.newid), "--timeout", "30", "--forceStop", "1")
            observed = power_on(a)
        say(f"watching for {a.seconds}s")
        watch(server, a.seconds)
        if command:
            _, out, err = in_clone(a, "sh", "-c", command, timeout=120)
            print("--- command inside the clone\n" + out + err + "---", flush=True)
            time.sleep(6)
        state = health(a)
        blocked = sum(int(x) for x in re.findall(r"counter packets (\d+)", sh("nft", "list", "table", "inet", TABLE)))
        booted = sh("pct", "status", str(a.newid)).strip().endswith("running")
        with open(os.path.join(work, "events.jsonl")) as f:
            events = [json.loads(x) for x in f if x.strip()]
    finally:
        with no_interrupt():
            say("destroying the clone")
            if created:
                try:
                    if config(a.newid).get("description", "").strip().startswith(run_id):
                        if config(a.newid).get("lock") == "mounted":  # stopped while preparing the disk
                            sh("pct", "unlock", str(a.newid), check=False)
                            sh("umount", "-R", f"/var/lib/lxc/{a.newid}/rootfs", check=False)
                        sh("pct", "stop", str(a.newid), check=False)
                        sh("pct", "destroy", str(a.newid), "--purge")
                    else:
                        print(f"WARNING: {a.newid} does not carry this run's mark, left alone")
                    drop_volumes(run_id, volumes)
                except RuntimeError as e:
                    print("WARNING: clone cleanup:", e)
            for p in (server, gate):
                if p:
                    p.kill()
                    p.wait()
            network_down()
            sh("rm", "-rf", "--", work)

    result = summarise([e for e in events if e["t"] >= observed], observed)
    early = summarise([e for e in events if e["t"] < observed], began)
    result["while_changing"], result["change_downloads"] = early["actions"], early["downloads"]
    result["left_out"] = getattr(a, "left_out", {})
    result.update(source=a.src, hostname=src.get("hostname"), seconds=a.seconds, booted=booted, change_exit=code,
                  https_inspection=inspect, packets_blocked_at_host=blocked, complete=len(events) < MAX_EVENTS,
                  names=sorted({e["host"] for e in events if e["kind"] == "dns"}), **state)
    return result


def save(a, suffix, data, text):
    os.makedirs(a.out, mode=0o700, exist_ok=True)
    base = os.path.join(a.out, f"{a.src}-{time.strftime('%Y%m%d-%H%M%S')}-{a.newid}{suffix}")
    with open(base + ".json", "w") as f:
        json.dump(data, f, indent=1)
    with open(base + ".md", "w") as f:
        f.write(text)
    print(f"saved {base}.md\n\n{text}")


def run(a):
    src = preflight(a)
    with source_state(a) as snap:
        r = session(a, src, snap, "clone", command=a.exec)
    save(a, "", r, report(r))


def sessions(a, src, snap, jobs):
    """Run each clone in its own process, one by one or all together."""
    def child(pipe, n, title, change):
        a.newid += n
        use_names(a.newid)
        try:
            pipe.send(session(a, src, snap, title, reboot=True, change=change, took=took))
        except (RuntimeError, OSError) as e:
            pipe.send(f"{title}: {e}")
        except KeyboardInterrupt:
            pipe.send(f"{title}: stopped")
        finally:
            if change and took.value < 0:
                took.value = 0  # never leave the other clones waiting
    fork, running, results = multiprocessing.get_context("fork"), [], []
    took = fork.Value("d", -1.0)

    def collect(p, pipe):
        try:
            results.append(pipe.recv())
        except EOFError:
            results.append("a clone process died")
        p.join()
    try:
        for n, (title, change) in enumerate(jobs):
            mine, theirs = fork.Pipe(duplex=False)
            p = fork.Process(target=child, args=(theirs, n, title, change))
            p.start()
            theirs.close()
            running.append((p, mine))
            if not a.parallel:
                collect(p, mine)
                if isinstance(results[-1], str):
                    break
        if a.parallel:
            for p, mine in running:
                collect(p, mine)
    finally:
        with no_interrupt():
            for p, _ in running:
                if p.is_alive():
                    p.terminate()  # the child cleans up its own clone
            for p, _ in running:
                p.join()
    errors = [x for x in results if isinstance(x, str)]
    if errors:
        raise RuntimeError("; ".join(errors))
    return results


def rehearse(a):
    if not os.path.isfile(a.change):
        die(f"no such file: {a.change}")
    src = preflight(a, clones=3)
    with source_state(a) as snap:
        after, before, again = sessions(a, src, snap, [("after", a.change), ("before", None), ("again", None)])
    d = difference(before, after, again)
    save(a, "-rehearsal", {"verdict": d, "before": before, "again": again, "after": after},
         rehearsal_report(d, before, after, a))
    sys.exit(2 if d["problems"] else 1 if d["changed"] else 0)


# ---------------------------------------------------------------- reporting
KNOWN = [("stripe.com", "payment"), ("paypal.com", "payment"), ("graph.facebook.com", "WhatsApp / Meta message"),
         ("api.telegram.org", "Telegram message"), ("hooks.slack.com", "Slack message"), ("api.twilio.com", "SMS"),
         ("api.resend.com", "email"), ("api.sendgrid.com", "email"), ("discord.com", "Discord message"),
         ("debian.org", "system updates"), ("ubuntu.com", "system updates")]


def clean(s):
    """Text from the clone is untrusted: plain characters only."""
    return re.sub(r"[^\w .,:;/?&=<>()@…\[\]+%~-]", "?", str(s))[:160].replace("<", "‹").replace(">", "›")


def label(host):
    return next((v for k, v in KNOWN if host == k or host.endswith("." + k)), "")


def summarise(events, started):
    acts = collections.OrderedDict()
    syn, handled, files = collections.Counter(), collections.Counter(), []
    pulls = []
    for e in events:
        k, dest = e["kind"], (e.get("host", "?"), e.get("port", 0))
        if k == "syn":
            syn[dest] += 1
            continue
        if k in ("dns", "error"):
            continue
        if k == "package":
            handled[e["host"]] += e["new_connection"]
            files.append(e)
            continue
        if k == "image" and e["status"] != 403:
            handled[e["host"]] += e["new_connection"]
            pulls.append(e)
            continue
        if k == "image":
            handled[e["host"]] += e["new_connection"] - 1  # the shared line below adds 1
            what = f"wants image {e['image']}, not allowed by --images"
        elif k == "email":
            what = f"{e['recipients']} recipient(s) at {', '.join(e['to_domains'])}"
        elif k == "http":
            what = f"{e['method']} {e['path']}"
        else:
            what = {"tls_refused": "encrypted, clone refused our certificate", "raw": "unrecognised protocol"}.get(k, k)
        if k not in ("udp", "icmp", "ipv6"):
            handled[e.get("host")] += 1
        key = f"{k}|{dest[0]}:{dest[1]}|{what}"
        a = acts.setdefault(key, {"kind": k, "host": dest[0], "port": dest[1], "what": what, "count": 0, "recipients": 0,
                                  "sent_credentials": False, "first_seconds": round(max(0, e["t"] - started), 1)})
        a["count"] += 1
        a["last_seconds"] = round(max(0, e["t"] - started), 1)
        a["recipients"] += e.get("recipients", 0)
        a["sent_credentials"] |= e.get("sent_credentials", False)
    for (host, port), n in syn.items():
        if host not in handled:
            acts[f"syn|{host}:{port}|"] = {"kind": "syn", "host": host, "port": port, "count": n, "recipients": 0,
                "what": "tried to connect, no contents captured", "sent_credentials": False,
                "first_seconds": round(max(0, min(e["t"] for e in events if e["kind"] == "syn"
                                               and (e["host"], e["port"]) == (host, port)) - started), 1)}
    names = sorted({e["host"] for e in events if e["kind"] == "dns"})
    touched = {a["host"] for a in acts.values()} | {e["host"] for e in files + pulls}
    good = [e for e in files if e["status"] == 200]
    images = {}
    for e in pulls:
        i = images.setdefault(("" if e["host"] == "registry-1.docker.io" else e["host"] + "/")
                              + e["image"].removeprefix("library/"), {"tags": [], "bytes": 0, "failed": 0})
        if e["part"] == "manifests" and not e["ref"].startswith("sha256:") and e["ref"] not in i["tags"]:
            i["tags"].append(e["ref"])
        i["bytes"] += e["bytes"]
        i["failed"] += e["status"] != 200
    return {"downloads": {"images": images, "files": len(good), "bytes": sum(e["bytes"] for e in good), "failed": len(files) - len(good),
                          "packages": sorted({urllib.parse.unquote(e["file"]) for e in good if e["file"].endswith(".deb")})},
            "actions": acts, "looked_up_only": [n for n in names if n not in touched],
            "tcp_connections": sum(syn.values()), "tcp_handled": sum(handled.values())}


def refused(r):
    hosts = sorted({a["host"] for a in r["actions"].values() if a["kind"] == "tls_refused"})
    return ("**Some programs refused the test certificate, so what they sent is unknown, and steps that follow "
            "may be missing:** " + ", ".join(clean(h) for h in hosts)) if hosts else ""


def downloads(d):
    names = [clean(p.split("_")[0]) for p in d["packages"]]
    more = f" and {len(names) - 40} more" if len(names) > 40 else ""
    out = []
    if d["files"] or d["failed"]:
        out.append(f"{d['files']} files ({d['bytes'] / 1e6:.1f} MB) from official Debian/Ubuntu mirrors"
                   + (f", {d['failed']} failed" if d["failed"] else "") + "."
                   + (f" {len(names)} packages: " + ", ".join(names[:40]) + more + "." if names else ""))
    for name, i in d.get("images", {}).items():
        out.append(f"Image {clean(name)}{':' if i['tags'] else ''}{clean(', '.join(i['tags']))} ({i['bytes'] / 1e6:.1f} MB)"
                   + (f", {i['failed']} request(s) failed" if i["failed"] else "") + ".")
    return " ".join(out)


def left_out(r):
    disks = ", ".join(f"{k} ({clean(v)})" for k, v in r.get("left_out", {}).items())
    return [f"Disks left out of the clone, seen as empty folders: {disks}. Programs that need those files may behave differently.", ""] if disks else []


def report(r):
    acts = list(r["actions"].values())
    mails = [a for a in acts if a["kind"] == "email"]
    o = [f"# Ghostboot report: {r['hostname']} ({r['source']})", "",
         f"Clone ran {r['seconds']} s in a fake internet. Nothing below reached a real server.", "",
         f"- Clone running at the end: {'yes' if r['booted'] else 'NO'}",
         f"- Emails it tried to send: {sum(a['count'] for a in mails)} (to {sum(a['recipients'] for a in mails)} recipients)",
         f"- Outside services contacted: {len({a['host'] for a in acts if a['kind'] in ('http', 'tls_refused')})}",
         f"- TCP connections seen / explained: {r['tcp_connections']} / {r['tcp_handled']}",
         f"- HTTPS contents readable: {'yes' if r['https_inspection'] else 'no, only host names'}", ""] + left_out(r)
    if refused(r):
        o += [refused(r), ""]
    if downloads(r["downloads"]):
        o += ["The only real traffic: " + downloads(r["downloads"]), ""]
    if not r["complete"]:
        o += ["**Event limit reached: this list is incomplete.**", ""]
    o += ["| Destination | What it tried | Times | First at | Sent a key or password |", "|---|---|---|---|---|"]
    for a in sorted(acts, key=lambda a: a["first_seconds"]):
        l = label(a["host"])
        what = ("email, " if a["kind"] == "email" else "") + a["what"] + (f" ({l})" if l else "")
        o.append(f"| {clean(a['host'])}:{a['port']} | {clean(what)} | {a['count']} | {a['first_seconds']} s | "
                 f"{'yes' if a['sent_credentials'] else ''} |")
    if r["looked_up_only"]:
        o += ["", "Looked up but not contacted: " + ", ".join(clean(x) for x in r["looked_up_only"])]
    return "\n".join(o) + "\n"


def only_timing(x, y, seconds_x, seconds_y):
    """A job on a timer fits fewer runs in the window if the program starts
    later. Compare it with what its own rhythm predicts, allowing one run."""
    spread = lambda v: v.get("last_seconds", v["first_seconds"]) - v["first_seconds"]
    known, other, window = (x, y, seconds_y) if spread(x) >= spread(y) else (y, x, seconds_x)
    if spread(known) <= 10:
        return False  # a burst or a single event: every extra one counts
    every = spread(known) / (known["count"] - 1)
    expected = max(0, window - other["first_seconds"]) / every + 1
    return abs(other["count"] - expected) <= 1


def difference(before, after, again=None):
    """What the change did, seen from outside the server. 'again' is a second
    unchanged clone: whatever differs between the two varies on its own."""
    b, c = before["actions"], after["actions"]
    rows, timing, noise = [], [], []
    e = again["actions"] if again else b
    for k in sorted(set(b) | set(c) | set(e)):
        x, y, z = (v.get(k, {}).get("count", 0) for v in (b, c, e))
        kind = (b.get(k) or c.get(k) or e[k])["kind"]
        if x == y or (x and y and kind in ("udp", "icmp", "ipv6", "syn")):
            continue
        if x and y and only_timing(b[k], c[k], before["seconds"], after["seconds"]):
            timing.append({"host": b[k]["host"], "port": b[k]["port"], "before": x, "after": y,
                           "first_before": b[k]["first_seconds"], "first_after": c[k]["first_seconds"]})
            continue
        low, high = min(x, z), max(x, z)
        if low != high and low - (high - low) <= y <= high + (high - low):
            v = b.get(k) or c.get(k) or e[k]
            noise.append({"host": v["host"], "port": v["port"], "before": x, "again": z, "after": y})
            continue
        rows.append({"status": "NEW" if not x else "GONE" if not y else "MORE" if y > x else "FEWER",
                     "before": x, "after": y, **{f: (c.get(k) or b[k])[f] for f in ("kind", "host", "port", "what", "sent_credentials")}})
    order = ["NEW", "MORE", "GONE", "FEWER"]
    rows.sort(key=lambda r: (order.index(r["status"]), r["host"]))
    seen = set(b) | set(before["while_changing"]) | set(c) | set(e) | set(again["while_changing"] if again else ())
    during = [v for k, v in after["while_changing"].items() if k not in seen]
    minus = lambda f: [x for x in after[f] if x not in before[f] and not (again and x in again[f])]
    touched = {r["host"] for r in rows} | {v["host"] for v in during} | {
        n for n in after["names"] if MIRROR.fullmatch(n) or (n in REGISTRIES and after["change_downloads"].get("images"))}
    problems = []
    if after["change_exit"]:
        problems.append(f"the change failed with code {after['change_exit']}")
    for n, r in (("before", before), ("after", after), *([("again", again)] if again else [])):
        if not r["booted"]:
            problems.append(f"the '{n}' clone was not running at the end")
        if not r["complete"]:
            problems.append(f"the '{n}' list is incomplete, too many events")
    d = {"rows": rows, "timing": timing, "noise": noise, "during": during, "problems": problems,
         "new_names": [x for x in minus("names") if x not in touched],
         "new_failed_services": minus("failed_services"), "new_open_ports": minus("open_ports")}
    d["changed"] = any(d[k] for k in ("rows", "during", "new_names", "new_failed_services", "new_open_ports"))
    return d


def rehearsal_report(d, before, after, a):
    o = [f"# Before and after: {clean(after['hostname'])} ({after['source']})", "",
         f"Change tested: `{clean(os.path.basename(a.change))}`. Two unchanged clones and one changed clone, {a.seconds} s each, in a fake internet.", ""] + left_out(after)
    if d["problems"]:
        o += ["**Result: NOT RELIABLE.** " + "; ".join(d["problems"]).capitalize() + ".", ""]
    elif d["changed"]:
        o += ["**Result: this change alters what the server does. Read the list before applying it.**", ""]
    else:
        o += ["**Result: no difference seen during the test.**", ""]
    if refused(after):
        o += [refused(after), ""]
    what = lambda r: clean(("email, " if r["kind"] == "email" else "") + r["what"] + (f" ({label(r['host'])})" if label(r["host"]) else "")
                           + (", sends a key or password" if r["sent_credentials"] else ""))
    if d["rows"]:
        o += ["## After the change", "", "| | Destination | What | Before | After |", "|---|---|---|---|---|"]
        o += [f"| {r['status']} | {clean(r['host'])}:{r['port']} | {what(r)} | {r['before']} | {r['after']} |" for r in d["rows"]] + [""]
    if d["timing"]:
        o += ["Repeating jobs with a different count that their timing explains (not counted as a change): " + "; ".join(
            f"{clean(t['host'])} {t['before']} → {t['after']}, first at {t['first_before']:.0f} s → {t['first_after']:.0f} s"
            for t in d["timing"]), ""]
    if d["noise"]:
        o += ["Varies on its own, also without the change (not counted): " + "; ".join(
            f"{clean(t['host'])} {t['before']} and {t['again']} times without, {t['after']} with" for t in d["noise"]), ""]
    if d["during"]:
        o += ["## Only while the change was running", ""]
        o += [f"- {clean(r['host'])}:{r['port']}: {what(r)}, {r['count']} time(s)" for r in d["during"]] + [""]
    if downloads(after["change_downloads"]):
        o += ["Downloaded for the change (real traffic): " + downloads(after["change_downloads"]), ""]
    for key, title in (("new_failed_services", "Services that now fail"), ("new_open_ports", "Newly open ports"),
                       ("new_names", "New names looked up, not contacted")):
        if d[key]:
            o += [f"{title}: " + ", ".join(clean(x) for x in d[key]), ""]
    same = sum(1 for k, v in after["actions"].items() if before["actions"].get(k, {}).get("count") == v["count"])
    o.append(f"Unchanged outside actions: {same}")
    return "\n".join(o) + "\n"


def compare(a):
    old, new = (json.load(open(p)) for p in (a.before, a.after))
    for r in (old, new):
        r.setdefault("while_changing", {})
    d = difference(old, new)
    for r in d["rows"]:
        print(f"{r['status']:5} {clean(r['host'])}:{r['port']}  {clean(r['what'])}  {r['before']} -> {r['after']}")
    if not d["changed"]:
        print("No difference.")
    sys.exit(2 if d["problems"] else 1 if d["changed"] else 0)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("src", type=int)
    common.add_argument("--newid", type=int, default=9900)
    common.add_argument("--seconds", type=int, default=90, help="how long to watch each clone")
    common.add_argument("--packages", action="store_true",
                        help="let the clone download real packages, only from official Debian/Ubuntu mirrors")
    common.add_argument("--without", default="", metavar="mp0,mp1",
                        help="leave out the extra disks (all of them): the clone gets only the main disk")
    common.add_argument("--images", default="", metavar="NAME,NAME",
                        help="let the clone download these container images, for example nginx,ghcr.io/owner/app")
    common.add_argument("--out", default="/root/ghostboot")
    r = s.add_parser("run", parents=[common], help="clone, boot in the fake internet, report")
    r.add_argument("--exec", help="also run this command inside the clone")
    h = s.add_parser("rehearse", parents=[common], help="test a change on a clone and report only the difference")
    h.add_argument("--change", required=True, help="script to test, run inside one of the three clones")
    h.add_argument("--settle", type=int, default=15, help="seconds between boot and the change")
    h.add_argument("--parallel", action="store_true", help="run the three clones at once: faster, needs memory for all")
    h.add_argument("--change-timeout", type=int, default=600)
    c = s.add_parser("compare", help="compare two saved 'run' reports")
    c.add_argument("before")
    c.add_argument("after")
    k = s.add_parser("cleanup", help="remove a leftover fake network")
    k.add_argument("--newid", type=int, default=9900)
    n = s.add_parser("_net")
    n.add_argument("dir")
    n.add_argument("wire")
    n.add_argument("gate")
    n.add_argument("real")
    g = s.add_parser("_gate")
    g.add_argument("path")
    g.add_argument("real")
    g.add_argument("images")
    a = p.parse_args()
    if a.cmd == "run":
        run(a)
    elif a.cmd == "rehearse":
        rehearse(a)
    elif a.cmd == "compare":
        compare(a)
    elif a.cmd == "cleanup":
        use_names(a.newid)
        network_down()
    elif a.cmd == "_gate":
        Gate(a.path, a.real == "packages", a.images).serve()
    else:
        global VN
        VN = a.wire
        FakeNet(a.dir, a.gate or None, a.real == "packages").serve()


if __name__ == "__main__":
    # exit codes: 0 no difference, 1 difference found, 2 not reliable or failed
    try:
        main()
    except (RuntimeError, OSError) as e:
        print(f"FAILED: {e}", file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        print("stopped, everything was cleaned up", file=sys.stderr)
        sys.exit(130)
