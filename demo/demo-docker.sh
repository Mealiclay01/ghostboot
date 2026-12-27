#!/bin/bash
# Runs n8n in Docker with fake accounts in the demo container.
# n8nio/n8n:1.123.112 must already be pulled. Run with the network cut.
set -e
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
mkdir -p /opt/n8n; cd /opt/n8n
cat > compose.yaml <<'U'
services:
  n8n:
    image: n8nio/n8n:1.123.112
    restart: unless-stopped
    ports: ["5678:5678"]
    environment:
      N8N_ENCRYPTION_KEY: demo-only-not-a-secret
      N8N_SECURE_COOKIE: "false"
      N8N_RUNNERS_ENABLED: "true"
    volumes: ["data:/home/node/.n8n", "/opt/n8n/import:/import:ro"]
volumes:
  data:
U
mkdir -p import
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
],open("import/wf.json","w"))
json.dump([
 {"id":"credsmtp00000001","name":"Fake SMTP","type":"smtp","data":{"user":"shop","password":"not-a-real-password","host":"smtp.mailer.example","port":465,"secure":True}},
 {"id":"credtele00000001","name":"Fake Telegram","type":"telegramApi","data":{"accessToken":"123456789:FAKEFAKEFAKEFAKE","baseUrl":"https://api.telegram.org"}}],open("import/cr.json","w"))
P
chmod -R a+rX import
N="docker compose run --rm -T n8n"
$N import:credentials --input=/import/cr.json 2>&1 | tail -1
$N import:workflow --input=/import/wf.json 2>&1 | tail -1
$N update:workflow --all --active=true 2>&1 | tail -1
rm import/*.json
docker compose up -d 2>&1 | tail -1
sleep 20; docker compose ps; docker compose exec -T n8n wget -qO- http://127.0.0.1:5678/healthz; echo; docker compose logs --no-log-prefix | grep -E "Version|Activated|ready"
