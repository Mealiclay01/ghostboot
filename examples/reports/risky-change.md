# Before and after: demo-shop (9500)

Change tested: `risky-change.sh`. Two unchanged clones and one changed clone, 20 s each, in a fake internet.

**Result: this change alters what the server does. Read the list before applying it.**

## After the change

| | Destination | What | Before | After |
|---|---|---|---|---|
| NEW | metrics.vendor.example:443 | POST /v2/ingest, sends a key or password | 0 | 1 |
| MORE | smtp.mailer.example:587 | email, 1 recipient(s) at example.com, sends a key or password | 14 | 28 |
| GONE | api.telegram.org:443 | POST /‹masked›/sendMessage (Telegram message), sends a key or password | 1 | 0 |

## Only while the change was running

- paste.example:443: POST /upload, 1 time(s)

Services that now fail: cache.service

Newly open ports: 0.0.0.0:9100

Unchanged outside actions: 3
