# x402 LLM Web

**Paid Remote MCP Server & Clean-Web / `llms.txt` / Agent-Readiness Auditor on Base Mainnet (`eip155:8453`, native USDC)**

Target Production Endpoint: `https://x402-llm-web.xiaolin-tools.workers.dev`  
Remote MCP Endpoint (Streamable HTTP): `https://x402-llm-web.xiaolin-tools.workers.dev/mcp`

## Why AI Agents Use This
Raw HTML pages waste tokens on navigation/footer chrome, expose agents to hidden DOM/comment/Unicode prompt injections, and lack structured machine-discovery metadata. `x402 LLM Web` provides deterministic, SSRF-hardened web preparation and agent-readiness checks:

| Tool / Endpoint | Price (Base USDC) | Purpose |
| :--- | :--- | :--- |
| `inspect_robots_llms` / `GET /v1/web/robots-llms?url=...` | **FREE** | Parses `/robots.txt` AI crawler policies (`GPTBot`, `ClaudeBot`, `PerplexityBot`, etc.) and checks `/llms.txt` |
| `fetch_clean_markdown` / `GET /v1/web/clean-markdown?url=...` | **$0.005** | Extracts token-efficient clean Markdown while stripping scripts, nav/footer, hidden elements, HTML comments, invisible Unicode & prompt injections |
| `generate_llms_txt` / `GET /v1/web/generate-llms-txt?url=...` | **$0.015** | Synthesizes a spec-compliant `llms.txt` from page metadata, headings, documentation links, and API/MCP endpoints |
| `audit_agent_readiness` / `GET /v1/web/agent-readiness?url=...` | **$0.025** | Audits `robots.txt`, `llms.txt`, `api-catalog`, `.well-known/x402`, SEP-2127 Server Card, A2A Agent Card, `openapi.json`, and `text/markdown` negotiation |

## MCP Client Config
```json
{
  "mcpServers": {
    "x402-llm-web": {
      "type": "streamable-http",
      "url": "https://x402-llm-web.xiaolin-tools.workers.dev/mcp"
    }
  }
}
```

## Run Tests
```bash
node test_llm_web.mjs
```
