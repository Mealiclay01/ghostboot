#!/bin/sh
# Harmless: changes a setting and a comment.
echo 'net.ipv4.tcp_fin_timeout = 30' > /etc/sysctl.d/90-tuning.conf
sed -i '2i # reviewed' /usr/local/bin/shop-jobs
