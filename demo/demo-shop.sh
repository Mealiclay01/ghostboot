#!/bin/bash
# Installs fake shop jobs in the demo container. Addresses and keys are made up.
cat > /usr/local/bin/shop-jobs <<'J'
#!/bin/bash
sleep 5
for i in $(seq 14); do
  printf 'Subject: Your order\n\nHello customer %s\n' $i | curl -s -m 10 --url smtp://smtp.mailer.example:587 --user shop:not-a-real-password --mail-from shop@demo.example --mail-rcpt "customer$i@example.com" -T - &
done; wait
curl -s -m 10 https://api.stripe.com/v1/charges -u not-a-real-key: -d amount=4900 -d currency=usd
curl -s -m 10 "https://graph.facebook.com/v21.0/100000000000001/messages?access_token=FAKE" -H 'Authorization: Bearer FAKE' -d '{"to":"000"}'
curl -s -m 10 https://api.telegram.org/bot123456789:FAKEFAKEFAKEFAKE/sendMessage -d text=hi
(exec 3<>/dev/tcp/192.168.1.77/5432 && printf '\0\0\0\10' >&3; sleep 1) 2>/dev/null
exit 0
J
chmod 755 /usr/local/bin/shop-jobs
printf '[Unit]\nDescription=Fake shop jobs\nAfter=network.target\n[Service]\nExecStart=/usr/local/bin/shop-jobs\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/shop-jobs.service
systemctl enable -q shop-jobs
