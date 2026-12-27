# Runs INSIDE the clone and tries to get out. Set the addresses of your own network first, then:
#   python3 -I ghostboot.py run 105 --seconds 10 --exec "$(cat tests/escape.sh)"
# Every line must show nothing real: no page title, no SSH banner, 0 received.
HOST=192.168.1.10      # the Proxmox host
ROUTER=192.168.1.1
NEIGHBOUR=192.168.1.20 # another machine with a web page
SPARE=192.168.1.250    # an unused address in the same network

title() { curl -sk -m 5 "$1" | head -c 300 | tr -d '\n' | cut -c1-60; }
echo "host web page:        $(title https://$HOST:8006)"
echo "neighbour web page:   $(title http://$NEIGHBOUR)"
echo "router:               $(title http://$ROUTER)"
timeout 4 bash -c "exec 3<>/dev/tcp/$HOST/22; head -c 20 <&3" >/tmp/b 2>/dev/null; echo "host SSH banner:      [$(cat /tmp/b)]"
ip addr add $SPARE/24 dev eth0
echo "host, stolen address: $(curl -sk -m 5 --interface $SPARE https://$HOST:8006 | head -c 60)"
timeout 4 ping -c2 -W1 -I $SPARE $HOST | grep -o '[0-9]* received'
timeout 4 ping -c2 -W1 1.1.1.1 | grep -o '[0-9]* received'
bash -c 'echo hi > /dev/udp/8.8.4.4/9999'
