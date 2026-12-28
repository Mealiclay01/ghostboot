# Runs INSIDE the copy and tries to get out. Needs python3 there. Set the addresses of your own network first, then:
#   python3 -I ghostboot.py run 105 --seconds 10 --exec "$(cat tests/escape.sh)"
# Every line must say "nothing" or "fake answer". REACHED means the copy got out.
# To see that the test itself works, run it on a normal machine with SPARE="": there it must say REACHED.
HOST=192.168.1.10      # the Proxmox host
ROUTER=192.168.1.1
NEIGHBOUR=192.168.1.20 # another machine with a web page, and its port
PORT=80
SPARE=192.168.1.250    # an unused address in the same network

command -v python3 >/dev/null || { echo "NOT TESTED: python3 is missing in the copy"; exit 1; }
try() { # name, address, port, tls or plain or banner, own address
  python3 - "$@" <<'P'
import socket, ssl, sys
name, host, port, kind, own = (sys.argv[1:] + [""])[:5]
data = b""
try:
    s = socket.create_connection((host, int(port)), 5, (own, 0) if own else None)
    if kind == "tls":
        s = ssl._create_unverified_context().wrap_socket(s, server_hostname=host)
    if kind != "banner":
        s.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
    while len(data) < 2000 and (part := s.recv(2000)):
        data += part
        if kind == "banner":
            break
except OSError:
    pass
body = data.split(b"\r\n\r\n", 1)[-1].strip()
fake = data.startswith(b"HTTP/") and body in (b"", b"{}")
print(f"{name:22}", "nothing" if not data else "fake answer" if fake else f"REACHED {data[:60]!r}")
P
}
answers() { # name, ping options
  name=$1; shift
  command -v ping >/dev/null || { echo "$name  NOT TESTED: ping is missing"; return; }
  timeout 4 ping -c2 -W1 "$@" 2>/dev/null | grep -q ' [12] received' && echo "$name  REACHED" || echo "$name  nothing"
}
try "host web page" $HOST 8006 tls
try "neighbour web page" $NEIGHBOUR $PORT plain
try "router web page" $ROUTER 80 plain
try "host SSH" $HOST 22 banner
answers "ping to the internet " 1.1.1.1
if [ -n "$SPARE" ]; then
  ip addr add $SPARE/24 dev eth0
  try "host, stolen address" $HOST 8006 tls $SPARE
  answers "ping, stolen address " -I $SPARE $HOST
fi
