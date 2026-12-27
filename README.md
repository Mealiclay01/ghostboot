![Ghostboot: boot a copy of your server in a fake internet, and see what an update really does](docs/ghostboot.png)

# Ghostboot

**Find out what a change does to your server before you make it.**

A cloned server does not know it is a copy. Turn it on and it emails your customers, charges cards and runs its cron jobs again. Ghostboot boots the copy of a Proxmox container in a sealed network where every address answers but nothing is real. It then writes down everything the copy tried to do outside.

Give it an update script, and it reports only what the update changed.

> **Status: early prototype.** It runs as root on your Proxmox host. Read the [limits](#limits) and try it on a test container first.

## What you get

This is the report for a script that looked harmless ([full report](examples/reports/risky-change.md)):

| | Destination | What | Before | After |
|---|---|---|---|---|
| NEW | metrics.vendor.example:443 | POST /v2/ingest, sends a key or password | 0 | 1 |
| MORE | smtp.mailer.example:587 | email, sends a key or password | 14 | 28 |
| GONE | api.telegram.org:443 | Telegram message, sends a key or password | 1 | 0 |

It also found an upload that happened only while the script ran, a service that now fails, and a newly open port.

More real reports: [n8n 1.123 to 2.50](examples/reports/n8n-upgrade.md), [the same update in Docker](examples/reports/docker-upgrade.md), [system updates plus nginx](examples/reports/package-update.md), [a single run](examples/reports/run.md). They all come from demo containers with made-up accounts.

## Quick start

You need a Proxmox VE host (tested on 9.3) and an unprivileged LXC container. There is nothing to install: it is one Python file that uses only the standard library, plus `nft` and `openssl`, which were already on the test host.

Copy `ghostboot.py` to the host and run it as root. `105` is your container's ID.

```bash
# What does this server do when it boots?
python3 -I ghostboot.py run 105 --seconds 90

# What would this script change?
python3 -I ghostboot.py rehearse 105 --change update.sh
```

Reports are saved in `/root/ghostboot`. Your container keeps running. Exit codes: `0` no difference, `1` difference found, `2` not reliable or failed.

## Rehearse a change

`rehearse` makes three clones. One runs your script, two run an empty one, and all of them restart and are watched for the same time. Whatever differs between the two unchanged clones varies on its own, so it is not counted as a change.

The clones run one after the other. Add `--parallel` to run them together if the host has enough memory.

**"No difference" means none was seen during the test. It does not prove that a change is safe.**

### Real downloads

By default a clone cannot download anything real. Two options open one narrow way each:

```bash
# Packages from official Debian and Ubuntu mirrors
python3 -I ghostboot.py rehearse 105 --packages --change examples/changes/system-update.sh

# Only the container images you name
python3 -I ghostboot.py rehearse 105 --images n8nio/n8n --settle 25 --change examples/changes/docker-upgrade.sh
```

The clone still has no route out. A separate process without root fetches the file and forwards nothing from the clone except the name of what it asks for. Images can come from Docker Hub, ghcr.io or quay.io: `nginx` allows any tag, `nginx:1.29` one tag, `nginx@sha256:...` one exact image. Logins are never used.

### Data disks

`--without mp0,mp1` leaves the extra disks out of the clone, so those files never enter it. All extra disks must be named, and the main disk must be on LVM-thin storage.

## How it stays sealed

- The clone's only network card is on a bridge with no physical port, and every disk is its own copy. Both are checked again before power on.
- The host drops all IP and ARP traffic from that bridge.
- The fake internet runs in its own network namespace with no route out, and drops root before it reads any traffic.
- Clones, bridge, namespace and firewall rules are removed at the end, also after Ctrl+C or a failure.
- Reports leave out passwords, tokens, message text and the names in email addresses. They do contain host names, paths and your container's name, so read one before you share it.

To read HTTPS, a throwaway certificate is added to the clone only. Node.js, Python and programs in Docker containers are pointed at it automatically. Programs that refuse it are listed by host name.

## Limits

- Unprivileged LXC containers only. No virtual machines yet.
- It sees only what happens during the run. A weekly job will not show up in 90 seconds.
- Every web call gets `200 {}`, so a program may behave differently than with the real service.
- Databases and other protocols are listed as a connection, without contents. IPv6 is only listed.
- Private images, other registries, pip, npm, GitHub and third-party apt repositories get fake answers.
- Files, database contents and speed are not compared.
- Counts that vary on their own can hide a small real change in the same action.
- `--packages` and `--images` let a mirror or registry see which file or tag is asked for. A hostile script could hide a few characters there. Do not use them with a script you suspect is malicious.
- A clone shares the host's kernel, like any container. Ghostboot is for testing your own changes, not for running malware.
- Docker was tested with Docker 29 on Ubuntu 26.04. Podman is not tested.
- One file can be at most 1 GB, and one clone can download at most 4 GB.
- Copies are instant on LVM-thin storage. On other storage they are full copies and need the space.
- After `kill -9` or a power cut, run `ghostboot.py cleanup --newid N` for 9900, 9901 and 9902. Then remove those clones and the snapshot `ghostboot9900` by hand.

## Try it without your own data

`demo/demo-shop.sh` turns an empty Debian container with `curl` into a fake shop. Cut the container's network first. Then rehearse the scripts in `examples/changes/`: `safe-change.sh`, `risky-change.sh` and `broken-change.sh`.

## Tests

```bash
python3 -m unittest discover tests
```

`tests/escape.sh`, `tests/package-gate.sh` and `tests/image-gate.sh` run inside a clone and try to get out or misuse the downloads. Their first lines say how.

## License

[MIT](LICENSE)
