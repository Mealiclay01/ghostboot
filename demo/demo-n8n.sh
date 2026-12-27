#!/bin/bash
# Configures n8n with fake accounts in the demo container. Run with the network cut.
# Needs Node.js, a user "n8n" with home /var/lib/n8n, and both n8n versions installed
# with npm in /opt/n8n-1.123.112 and /opt/n8n-2.50.20.
set -e
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
ln -sfn /opt/n8n-1.123.112 /opt/n8n
cat > /etc/systemd/system/n8n.service <<'U'
[Unit]
Description=n8n
After=networking.service network.target
[Service]
User=n8n
Environment=PATH=/usr/local/bin:/usr/bin:/bin N8N_USER_FOLDER=/var/lib/n8n N8N_ENCRYPTION_KEY=demo-only-not-a-secret N8N_SECURE_COOKIE=false N8N_RUNNERS_ENABLED=true
ExecStart=/opt/n8n/node_modules/.bin/n8n start
Restart=on-failure
[Install]
WantedBy=multi-user.target
U
python3 - <<'P'
import json
every={"rule":{"interval":[{"field":"seconds","secondsInterval":20}]}}
def wf(i,name,nodes):
    ns=[{"id":f"{i}-0","name":"Every 20s","type":"n8n-nodes-base.scheduleTrigger","typeVersion":1.2,"position":[0,0],"parameters":every}]
    conn={}; prev="Every 20s"
    for k,(n,t,v,p,c) in enumerate(nodes,1):
        d={"id":f"{i}-{k}","name":n,"type":"n8n-nodes-base."+t,"typeVersion":v,"position":[220*k,0],"parameters":p}
        if c: d["credentials"]=c
        ns.append(d); conn[prev]={"main":[[{"node":n,"type":"main","index":0}]]}; prev=n
    return {"id":i,"name":name,"active":False,"nodes":ns,"connections":conn,"settings":{"executionOrder":"v1"},"versionId":"00000000-0000-4000-8000-00000000000"+i[-1]}
smtp={"smtp":{"id":"credsmtp00000001","name":"Fake SMTP"}}
tg={"telegramApi":{"id":"credtele00000001","name":"Fake Telegram"}}
json.dump([
 wf("demoorders000001","Charge and email customer",[
  ("Charge card","httpRequest",4.2,{"method":"POST","url":"https://api.stripe.com/v1/charges","sendHeaders":True,"headerParameters":{"parameters":[{"name":"Authorization","value":"Bearer FAKE"}]},"sendBody":True,"bodyParameters":{"parameters":[{"name":"amount","value":"4900"}]},"options":{}},None),
  ("Email customer","emailSend",2.1,{"fromEmail":"shop@demo.example","toEmail":"customer@example.com","subject":"Your order","emailFormat":"text","text":"Thank you","options":{}},smtp)]),
 wf("demoalerts000002","Tell the team",[
  ("Telegram","telegram",1.2,{"chatId":"1","text":"New order","additionalFields":{}},tg)]),
],open("/tmp/wf.json","w"))
json.dump([
 {"id":"credsmtp00000001","name":"Fake SMTP","type":"smtp","data":{"user":"shop","password":"not-a-real-password","host":"smtp.mailer.example","port":465,"secure":True}},
 {"id":"credtele00000001","name":"Fake Telegram","type":"telegramApi","data":{"accessToken":"123456789:FAKEFAKEFAKEFAKE","baseUrl":"https://api.telegram.org"}}],open("/tmp/cr.json","w"))
P
chmod 644 /tmp/wf.json /tmp/cr.json
N="runuser -u n8n -- env HOME=/var/lib/n8n N8N_USER_FOLDER=/var/lib/n8n N8N_ENCRYPTION_KEY=demo-only-not-a-secret /opt/n8n/node_modules/.bin/n8n"
cd /var/lib/n8n
$N import:credentials --input=/tmp/cr.json 2>&1 | tail -2
$N import:workflow --input=/tmp/wf.json 2>&1 | tail -2
$N update:workflow --all --active=true 2>&1 | tail -2
rm /tmp/wf.json /tmp/cr.json
systemctl daemon-reload; systemctl enable -q --now n8n
sleep 25; systemctl is-active n8n; curl -s -m 5 -o /dev/null -w "web page %{http_code}\n" http://127.0.0.1:5678/healthz; journalctl -u n8n --no-pager -o cat | tail -25
