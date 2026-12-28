# Runs INSIDE the clone with --packages on, and tries to misuse the package gate:
#   python3 -I ghostboot.py run 105 --seconds 10 --packages --exec "$(cat tests/package-gate.sh)"
command -v curl >/dev/null || { echo "NOT TESTED: curl is missing in the clone"; exit 1; }
M=http://deb.debian.org/debian
code() { n=$1; shift; echo "$n $(curl -s -m 15 -o /tmp/o -w '%{http_code} %{size_download} bytes' "$@") [$(head -c 12 /tmp/o | tr -cd '[:print:]')]"; rm -f /tmp/o; }
code "real file (must work):      " $M/dists/trixie/Release.gpg
code "real file over HTTPS:       " https://deb.debian.org/debian/dists/trixie/Release.gpg
code "HEAD request:               " -I $M/dists/trixie/Release.gpg
code "secret in query:            " "$M/dists/trixie/Release.gpg?d=SECRET"
code "POST with body:             " -d SECRET $M/dists/trixie/Release.gpg
code "GET with body:              " -X GET -d SECRET $M/dists/trixie/Release.gpg
code "other folder on mirror:     " http://deb.debian.org/SECRET
code "path climbing:              " --path-as-is "$M/dists/../../SECRET"
code "lookalike host:             " http://deb.debian.org.evil.example/debian/dists/trixie/Release.gpg
code "docker hub:                 " https://registry-1.docker.io/v2/
code "github:                     " https://github.com/debian/dists/x
code "host header trick:          " -H "Host: evil.example" $M/dists/trixie/Release.gpg
code "router as mirror (by IP):   " -H "Host: deb.debian.org" http://192.168.1.1/debian/dists/trixie/Release.gpg
code "missing file:               " $M/pool/main/n/nope/nope_1_all.deb
