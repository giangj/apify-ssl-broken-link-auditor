# Bulk URL Status, Redirect Chain, SSL/TLS & Broken Link Checker (MCP + Batch)

Fast **HTTP + TLS** website health auditor and **Model Context Protocol (MCP)** Server. Check up to 100 URLs in parallel for HTTP status codes, multi-hop redirect chains, TTFB latency, live **SSL/TLS certificate expiry**, security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), canonical/noindex flags, and broken `4xx`/`5xx` outbound/internal links.

## Pricing (Pay-Per-Event)

| Event / Tool | Price (USD) | Per 1,000 | Description |
| :--- | :---: | :---: | :--- |
| `url-health-checked` (Primary) | `$0.003` | `$3.00` | Per URL checked (status, redirects, TTFB, SSL/TLS expiry, security headers, canonical/noindex). |
| `broken-link-audit` | `$0.01` | `$10.00` | Per HTML page where extracted page links are validated for `4xx`/`5xx` errors. |

**Zero-Charge-on-Error Guarantee**: No `actor-start` fee. Invalid, SSRF-blocked, or unreachable target URLs are never billed.

## Batch Actor Input Example

```json
{
  "urls": [
    "https://apify.com",
    "https://giangj.github.io/ai-stack-calc-web/"
  ],
  "checkSsl": true,
  "checkBrokenLinks": true,
  "maxLinksPerPage": 20,
  "maxConcurrency": 5
}
```

## Connect via MCP (Claude Desktop, Cursor, n8n, Make)

```json
{
  "mcpServers": {
    "ssl-broken-link-auditor": {
      "url": "https://<your-actor-standby-url>/mcp"
    }
  }
}
```

### Exposed MCP Tools
1. `check_url_health_ssl` — Single-URL status, redirects, TTFB, SSL expiry & security headers.
2. `audit_broken_links` — Full URL health + SSL + broken link crawl on extracted page links.
3. `batch_check_urls` — Parallel health & SSL inspection across 2–20 URLs.

## Related Tools

- [AI Website Intelligence & `llms.txt` Auditor (MCP)](https://apify.com/maroon_jumpstart/apify-mcp-site-intel?fpr=x69q1l)
- [B2B Contact Scraper & MX/SPF/DMARC Enricher (MCP)](https://apify.com/maroon_jumpstart/apify-b2b-contact-enricher?fpr=x69q1l)
- [Shopify & WooCommerce Product & Pricing Scraper (MCP)](https://apify.com/maroon_jumpstart/apify-shopify-woo-scraper?fpr=x69q1l)
- [Greenhouse, Lever & Ashby ATS Job Board Scraper (MCP)](https://apify.com/maroon_jumpstart/apify-ats-jobs-scraper?fpr=x69q1l)
- [Free AI API Cost & Automation ROI Calculator](https://giangj.github.io/ai-stack-calc-web/)
- Strategy Lab: [giangj/revenue-engine-lab](https://github.com/giangj/revenue-engine-lab)

## License

[MIT](./LICENSE) © 2026 `giangj`
