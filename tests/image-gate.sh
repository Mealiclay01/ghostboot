# Runs INSIDE the clone and tries to misuse the image gate:
#   python3 -I ghostboot.py run 105 --seconds 10 --images louislam/uptime-kuma --exec "$(cat tests/image-gate.sh)"
command -v curl >/dev/null || { echo "NOT TESTED: curl is missing in the clone"; exit 1; }
R=https://registry-1.docker.io/v2; Z=$(printf 'a%.0s' $(seq 64))
code() { n=$1; shift; echo "$n $(curl -s -m 20 -o /tmp/o -w '%{http_code} %{size_download} bytes' "$@") [$(head -c 12 /tmp/o | tr -cd '[:print:]')]"; }
code "allowed image (must work):  " $R/louislam/uptime-kuma/manifests/1
D=$(grep -o 'sha256:[0-9a-f]*' /tmp/o | head -1)
code "its first part (must work): " $R/louislam/uptime-kuma/manifests/$D
B=$(grep -o 'sha256:[0-9a-f]*' /tmp/o | head -1)
code "its config (must work):     " $R/louislam/uptime-kuma/blobs/$B
code "HEAD (must work):           " -I $R/louislam/uptime-kuma/manifests/1
code "invented digest SECRET:     " $R/louislam/uptime-kuma/manifests/sha256:$Z
code "invented layer SECRET:      " $R/louislam/uptime-kuma/blobs/sha256:$Z
code "other image SECRET:         " $R/secret/image/manifests/1
code "known part, other image:    " $R/library/nginx/blobs/$B
code "same name on ghcr:          " https://ghcr.io/v2/louislam/uptime-kuma/manifests/1
code "secret in query:            " "$R/louislam/uptime-kuma/manifests/1?d=SECRET"
code "path climbing:              " --path-as-is "$R/louislam/../secret/manifests/1"
code "upload:                     " -d SECRET $R/louislam/uptime-kuma/blobs/uploads/
code "body on GET:                " -X GET -d SECRET $R/louislam/uptime-kuma/manifests/1
code "login:                      " -u me:SECRET "https://auth.docker.io/token?scope=repository:louislam/uptime-kuma:pull"
code "packages stay closed:       " http://deb.debian.org/debian/dists/trixie/Release.gpg
