# Bulk URL Status, Redirect Chain, SSL/TLS & Broken Link Checker (MCP + Batch)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-giangj-apify-ssl-broken-link-auditor-125f11cb/badge.svg)](https://www.tensorblock.co/mcp/servers/github-giangj-apify-ssl-broken-link-auditor-125f11cb)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/giangj/apify-ssl-broken-link-auditor)
[![giangj/apify-ssl-broken-link-auditor MCP server](https://glama.ai/mcp/servers/giangj/apify-ssl-broken-link-auditor/badges/score.svg)](https://glama.ai/mcp/servers/giangj/apify-ssl-broken-link-auditor)

Fast **HTTP + TLS** website health auditor and **Model Context Protocol (MCP)** Server. Check up to 100 URLs in parallel for HTTP status codes, multi-hop redirect chains, TTFB latency, live **SSL/TLS certificate expiry**, security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), canonical/noindex flags, and broken `4xx`/`5xx` outbound/internal links.

- **Pay-Per-Event (Zero-Charge-on-Error):** `$0.003` per checked URL (**`$3 / 1,000 URLs`**) and `$0.01` per broken-link page audit. No `actor-start` fee.
- **Standby MCP Server (`/mcp`):** Run automated uptime, TLS, and SEO hygiene checks straight from **Claude Desktop**, **Cursor**, **n8n**, or **Make.com**.
- **Built-in SSRF Protection:** Blocks `localhost`, `.local`, `.internal`, private IPv4/IPv6 ranges, cloud metadata (`169.254.169.254`), and embedded URL credentials.

---

## Top Use Cases

- **SSL/TLS Expiry Monitoring:** Catch certificates approaching expiration across client domains before downtime hits (`sslValid`, `sslDaysRemaining`, `sslProtocol`).
- **SEO & Technical Migration Audits:** Verify bulk `301`/`302` redirect chains, `canonical`/`noindex` tags, `TTFB` speed, and broken `4xx`/`5xx` links after site launches.
- **Security Header Grading:** Score domains on `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy` (`securityHeadersScore`).
- **Agency Lead Audit Hooks:** Automatically audit prospect websites and surface broken links, expired certs, or missing security headers in outbound pitches.

---

## Pricing & Cost Comparison (Pay-Per-Event)

| Option | Price per 1,000 URLs | Headless Overhead | Charge on Unreachable URLs |
| :--- | :---: | :---: | :---: |
| **This Actor (`url-health-checked`)** | **$3.00** (`$0.003`/URL) | **$0** (HTTP + native TLS) | **No ($0)** |
| **Broken Link Audit (`broken-link-audit`)** | **$0.01 / page** | **$0** (HTTP + Cheerio) | **No ($0)** |
| Headless Browser SEO Crawler | $15 – $40+ | High (compute + memory) | Usually yes |
| Monitoring / SEO SaaS Plans | $29 – $149 / mo | Fixed seat pricing | Monthly lock-in |

Estimate your monthly savings at [Scraping & MCP Cost Benchmark](https://giangj.github.io/ai-stack-calc-web/?tab=scraping&wl=ssl-links&rec=20000).

---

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

## Sample Output (Dataset Item)

```json
{
  "url": "https://apify.com",
  "finalUrl": "https://apify.com/",
  "statusCode": 200,
  "redirectCount": 0,
  "ttfbMs": 142,
  "sslValid": true,
  "sslDaysRemaining": 68,
  "sslProtocol": "TLSv1.3",
  "securityHeadersScore": 80,
  "linksChecked": 20,
  "brokenLinkCount": 0,
  "error": null
}
```

---

## Quick Start Integrations

### cURL (Synchronous Apify API)

```bash
curl -X POST "https://api.apify.com/v2/acts/maroon_jumpstart~apify-ssl-broken-link-auditor/run-sync-get-dataset-items?token=$APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "urls": ["https://apify.com"],
    "checkSsl": true,
    "checkBrokenLinks": true,
    "maxLinksPerPage": 20
  }'
```

### Node.js (`apify-client`)

```javascript
import { ApifyClient } from 'apify-client';

const client = new ApifyClient({ token: process.env.APIFY_TOKEN });
const run = await client.actor('maroon_jumpstart/apify-ssl-broken-link-auditor').call({
    urls: ['https://apify.com', 'https://giangj.github.io/ai-stack-calc-web/'],
    checkSsl: true,
    checkBrokenLinks: true,
    maxLinksPerPage: 20,
    maxConcurrency: 5,
});

const { items } = await client.dataset(run.defaultDatasetId).listItems();
console.log(items);
```

### Python (`apify-client`)

```python
import os
from apify_client import ApifyClient

client = ApifyClient(os.environ["APIFY_TOKEN"])
run = client.actor("maroon_jumpstart/apify-ssl-broken-link-auditor").call(run_input={
    "urls": ["https://apify.com"],
    "checkSsl": True,
    "checkBrokenLinks": True,
})

for item in client.dataset(run["defaultDatasetId"]).iterate_items():
    print(item["url"], item["statusCode"], item["sslDaysRemaining"], item["brokenLinkCount"])
```

### MCP Server (Claude Desktop, Cursor, n8n, Make)

```json
{
  "mcpServers": {
    "ssl-broken-link-auditor": {
      "url": "https://<your-actor-standby-url>/mcp"
    }
  }
}
```

**Exposed MCP Tools:**
1. `check_url_health_ssl` — Single-URL status, redirects, TTFB, SSL expiry & security headers.
2. `audit_broken_links` — Full URL health + SSL + broken link crawl on extracted page links.
3. `batch_check_urls` — Parallel health & SSL inspection across 2–20 URLs.

---

## FAQ

### How much does it cost to check 1,000 URLs for HTTP status and SSL expiry?
At `$0.003` per checked URL (`url-health-checked`), 1,000 URLs cost **`$3.00`** with no `actor-start` fee.

### Can I disable broken-link crawling for faster SSL/status checks?
Yes. Set `checkBrokenLinks: false` (or `maxLinksPerPage: 0`) to check status codes, redirect chains, TTFB, TLS certificates, and security headers at maximum speed.

### Which security headers are checked?
`Strict-Transport-Security (HSTS)`, `Content-Security-Policy (CSP)`, `X-Frame-Options`, `X-Content-Type-Options`, and `Referrer-Policy`.

### Am I charged for invalid or unreachable URLs?
No. Invalid, SSRF-blocked, or unreachable targets are never billed.

---

## Full HTTP + MCP Actor Suite

| Actor | Best For | Starting Price |
| :--- | :--- | :---: |
| **[B2B Contact Scraper & MX/SPF/DMARC Enricher (MCP)](https://apify.com/maroon_jumpstart/apify-b2b-contact-enricher?fpr=x69q1l)** | Emails, phones, socials, 30+ tech/ad pixels & live DNS checks | `$8 / 1,000` |
| **[AI Website Intelligence & `llms.txt` Auditor (MCP)](https://apify.com/maroon_jumpstart/apify-mcp-site-intel?fpr=x69q1l)** | AI-readiness score (`0–100`), `robots.txt` AI crawlers & clean RAG Markdown | `$5 / 1,000` |
| **[Shopify & WooCommerce Product & Pricing Scraper (MCP)](https://apify.com/maroon_jumpstart/apify-shopify-woo-scraper?fpr=x69q1l)** | Prices, discounts, SKU, variants & stock status | `$1 / 1,000` |
| **[Greenhouse, Lever & Ashby ATS Jobs Scraper (MCP)](https://apify.com/maroon_jumpstart/apify-ats-jobs-scraper?fpr=x69q1l)** | Open roles, remote flags, departments & salary ranges | `$2 / 1,000` |

- Free FinOps Tool: [AI API Cost & Automation ROI Calculator](https://giangj.github.io/ai-stack-calc-web/)
- Strategy Lab: [giangj/revenue-engine-lab](https://github.com/giangj/revenue-engine-lab)

## Try it on Glama

View this server's listing on [Glama](https://glama.ai/mcp/servers/giangj/apify-ssl-broken-link-auditor) to:

- browse the server's tools and check its quality score
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

## License

[MIT](./LICENSE) © 2026 `giangj`
