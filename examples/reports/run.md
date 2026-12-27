# Ghostboot report: demo-shop (9500)

Clone ran 5 s in a fake internet. Nothing below reached a real server.

- Clone running at the end: yes
- Emails it tried to send: 14 (to 14 recipients)
- Outside services contacted: 3
- TCP connections seen / explained: 18 / 18
- HTTPS contents readable: yes

| Destination | What it tried | Times | First at | Sent a key or password |
|---|---|---|---|---|
| smtp.mailer.example:587 | email, 1 recipient(s) at example.com | 14 | 9.9 s | yes |
| api.stripe.com:443 | POST /v1/charges (payment) | 1 | 10.0 s | yes |
| graph.facebook.com:443 | POST /v21.0/‹id›/messages?access_token=… (WhatsApp / Meta message) | 1 | 10.1 s | yes |
| api.telegram.org:443 | POST /‹masked›/sendMessage (Telegram message) | 1 | 10.2 s | yes |
| 192.168.1.77:5432 | unrecognised protocol | 1 | 10.2 s |  |
