# SiteReady: website launch audit (remote MCP server)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-wiks-sq-siteready-mcp-9063221a/badge.svg)](https://www.tensorblock.co/mcp/servers/github-wiks-sq-siteready-mcp-9063221a)

Ask your AI assistant whether a website is ready to ship. SiteReady runs live checks a model can't do on its own and returns a prioritized fix list.

**Endpoint (streamable HTTP):** `https://siteready.marginnotes.me/mcp` · [Website](https://siteready.marginnotes.me/) · free for 20 audits a day, no account

## Install

```bash
claude mcp add --transport http siteready https://siteready.marginnotes.me/mcp
```

Cursor (`mcp.json`): `{"mcpServers":{"siteready":{"url":"https://siteready.marginnotes.me/mcp"}}}`

VS Code (`.vscode/mcp.json`): `{"servers":{"siteready":{"type":"http","url":"https://siteready.marginnotes.me/mcp"}}}`

## Tools

| Tool | Checks |
|---|---|
| `audit_site` | all of the below |
| `check_tls` | certificate expiry, hostname, chain, key, TLS versions |
| `check_security_headers` | HSTS, CSP, framing, referrer and permissions policy, cookie flags |
| `check_redirects` | http/https, www, chains, loops, canonical tag |
| `check_email_auth` | SPF, DKIM, DMARC |
| `check_ai_crawlers` | robots.txt rules for AI agents, sitemap, llms.txt |
| `audit_sites` | Pro (not on sale yet): up to 10 domains per call |

Example prompt: *"Use siteready to audit example.com and write the nginx changes for every failing check."*

## Privacy and limits

Only public websites (private and reserved addresses are refused). Usage is counted with a hashed IP; checked domains are not stored. This is a configuration check, not a penetration test.

## Self-host

Python 3 standard library plus `dig` and `openssl`: `PORT=8102 python3 server.py`.

MIT license.

## Try it online

SiteReady is listed on Glama: [browse the tools, check the quality score and test the server in the MCP Inspector](https://glama.ai/mcp/connectors/me.marginnotes.siteready/siteready).

[![SiteReady MCP connector](https://glama.ai/mcp/connectors/me.marginnotes.siteready/siteready/badges/score.svg)](https://glama.ai/mcp/connectors/me.marginnotes.siteready/siteready)

[![wiks-sq/siteready-mcp MCP server](https://glama.ai/mcp/servers/wiks-sq/siteready-mcp/badges/score.svg)](https://glama.ai/mcp/servers/wiks-sq/siteready-mcp)

---

Free and open source. If it saves you time, you can [buy me a coffee](https://buymeacoffee.com/wikssq) ☕
