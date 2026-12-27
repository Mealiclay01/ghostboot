# Before and after: demo-n8n (9510)

Change tested: `n8n-upgrade.sh`. Two unchanged clones and one changed clone, 75 s each, in a fake internet.

**Result: this change alters what the server does. Read the list before applying it.**

## After the change

| | Destination | What | Before | After |
|---|---|---|---|---|
| NEW | api.n8n.io:443 | GET /api/mcp-servers?version=…&pagination5Bpage5D=…&pagination5BpageSize5D=… | 0 | 1 |
| NEW | ph.n8n.io:443 | POST /batch/ | 0 | 1 |
| GONE | us.i.posthog.com:443 | POST /batch/ | 1 | 0 |
| GONE | us.i.posthog.com:443 | POST /decide/?v=… | 5 | 0 |

Repeating jobs with a different count that their timing explains (not counted as a change): smtp.mailer.example 3 → 1, first at 43 s → 75 s; api.stripe.com 3 → 1, first at 42 s → 75 s; api.telegram.org 3 → 1, first at 43 s → 75 s

Unchanged outside actions: 1
