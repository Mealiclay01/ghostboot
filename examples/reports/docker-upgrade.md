# Before and after: demo-docker (9520)

Change tested: `docker-upgrade.sh`. Two unchanged clones and one changed clone, 75 s each, in a fake internet.

**Result: this change alters what the server does. Read the list before applying it.**

## After the change

| | Destination | What | Before | After |
|---|---|---|---|---|
| NEW | api.n8n.io:443 | GET /api/mcp-servers?version=…&pagination5Bpage5D=…&pagination5BpageSize5D=… | 0 | 1 |
| GONE | us.i.posthog.com:443 | POST /batch/ | 1 | 0 |
| GONE | us.i.posthog.com:443 | POST /decide/?v=… | 1 | 0 |

Repeating jobs with a different count that their timing explains (not counted as a change): smtp.mailer.example 2 → 1, first at 58 s → 71 s; api.stripe.com 2 → 1, first at 58 s → 70 s; api.telegram.org 2 → 1, first at 58 s → 70 s

Downloaded for the change (real traffic): Image n8nio/n8n:2.50.20 (279.3 MB).


Unchanged outside actions: 1
