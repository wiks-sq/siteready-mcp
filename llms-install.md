# Installing SiteReady in Cline

SiteReady is a hosted (remote) MCP server. There is nothing to clone, build or run, and no API key.

1. Open Cline's MCP settings file, `cline_mcp_settings.json` (in the Cline extension: MCP Servers > Configure MCP Servers; Cline CLI: `<data dir>/settings/cline_mcp_settings.json`, default `~/.cline/data/settings/`). Create it if it does not exist.
2. Add this entry inside `mcpServers`, keeping any servers already there:

```json
{
  "mcpServers": {
    "siteready": {
      "type": "streamableHttp",
      "url": "https://siteready.marginnotes.me/mcp"
    }
  }
}
```

The `type` must be `streamableHttp` (not `sse`).

3. Verify: the server should list these tools: `audit_site`, `check_tls`, `check_security_headers`, `check_redirects`, `check_email_auth`, `check_ai_crawlers`, `audit_sites`.
4. Try it: "Use siteready to audit example.com".

Free for 20 audits a day, no account.
