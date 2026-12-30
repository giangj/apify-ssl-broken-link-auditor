import { describe, expect, it, vi } from 'vitest';
import type { AddressInfo } from 'node:net';
import { auditUrlHealth, scoreSecurityHeaders } from '../src/auditor.js';
import { createExpressApp } from '../src/mcpServer.js';
import { assertSafePublicUrl, type LinkChecker, type TraceFetcher } from '../src/security.js';
import type { SslInspector } from '../src/sslInspector.js';

describe('security & redirect SSRF checks', () => {
    it('blocks localhost, private IPs, metadata, credentials, and non-HTTP schemes', () => {
        expect(() => assertSafePublicUrl('http://localhost:8080')).toThrow();
        expect(() => assertSafePublicUrl('http://169.254.169.254/latest/meta-data/')).toThrow();
        expect(() => assertSafePublicUrl('http://10.0.0.5/')).toThrow();
        expect(() => assertSafePublicUrl('http://[::1]/')).toThrow();
        expect(() => assertSafePublicUrl('ftp://example.com/a')).toThrow();
        expect(() => assertSafePublicUrl('https://user:pass@example.com/')).toThrow();
    });
});

describe('scoreSecurityHeaders', () => {
    it('scores all 5 core headers accurately', () => {
        const res = scoreSecurityHeaders({
            'strict-transport-security': 'max-age=31536000',
            'x-frame-options': 'DENY',
            'x-content-type-options': 'nosniff',
        });
        expect(res.score).toBe(60);
        expect(res.present).toHaveLength(3);
        expect(res.missing).toEqual(['content-security-policy', 'referrer-policy']);
    });
});

describe('auditUrlHealth', () => {
    const mockSsl: SslInspector = async (host) => ({
        host,
        sslValid: true,
        issuer: "Let's Encrypt",
        subject: host,
        validFrom: '2026-11-01T00:00:00.000Z',
        validTo: '2027-01-15T00:00:00.000Z',
        sslDaysRemaining: 18,
        isExpired: false,
        isExpiringSoon: true,
        sslProtocol: 'TLSv1.3',
        sslError: null,
    });

    it('traces redirect chain, grades security headers, detects canonical mismatch & broken links', async () => {
        const mockFetcher: TraceFetcher = async () => ({
            initialUrl: 'http://acme.example/',
            finalUrl: 'https://acme.example/',
            statusCode: 200,
            ok: true,
            redirectChain: [{ url: 'http://acme.example/', status: 301, location: 'https://acme.example/' }],
            redirectCount: 1,
            ttfbMs: 84,
            contentType: 'text/html; charset=utf-8',
            headers: {
                'strict-transport-security': 'max-age=31536000',
                'content-security-policy': "default-src 'self'",
                'x-frame-options': 'SAMEORIGIN',
                'x-content-type-options': 'nosniff',
                'referrer-policy': 'strict-origin-when-cross-origin',
            },
            body: `<html><head>
                <meta name="robots" content="index, follow" />
                <link rel="canonical" href="https://acme.example/home" />
            </head><body>
                <a href="https://acme.example/ok">OK</a>
                <a href="https://acme.example/missing">Broken</a>
                <a href="mailto:hi@acme.example">Email</a>
                <a href="http://127.0.0.1/secret">SSRF Ignored</a>
            </body></html>`,
        });

        const mockLinkChecker: LinkChecker = async (url) =>
            url.includes('/missing')
                ? { url, statusCode: 404, ok: false, reason: 'HTTP 404' }
                : { url, statusCode: 200, ok: true, reason: null };

        const result = await auditUrlHealth(
            'http://acme.example/',
            { checkSsl: true, checkBrokenLinks: true, maxLinksPerPage: 10 },
            { fetcher: mockFetcher, sslInspector: mockSsl, linkChecker: mockLinkChecker },
        );

        expect(result.redirectCount).toBe(1);
        expect(result.securityHeadersScore).toBe(100);
        expect(result.canonicalMismatch).toBe(true);
        expect(result.isNoindex).toBe(false);
        expect(result.sslChecked).toBe(true);
        expect(result.sslValid).toBe(true);
        expect(result.sslIsExpiringSoon).toBe(true);
        expect(result.sslProtocol).toBe('TLSv1.3');
        expect(result.linksChecked).toBe(2); // mailto & 127.0.0.1 skipped!
        expect(result.brokenLinkCount).toBe(1);
        expect(result.brokenLinks[0].statusCode).toBe(404);
        expect(result.brokenLinks[0].anchorText).toBe('Broken');
    });

    it('detects googlebot/none noindex, resolves <base href>, and skips self-links', async () => {
        const checkedTargets: string[] = [];
        const mockFetcher: TraceFetcher = async () => ({
            initialUrl: 'https://docs.example/guide',
            finalUrl: 'https://docs.example/guide',
            statusCode: 200,
            ok: true,
            redirectChain: [],
            redirectCount: 0,
            ttfbMs: 25,
            contentType: 'text/html',
            headers: {},
            body: `<html><head>
                <base href="https://docs.example/v2/" />
                <meta name="googlebot" content="none" />
                <link rel="canonical" href="guide" />
            </head><body>
                <a href="https://docs.example/guide#top">Self Link</a>
                <a href="missing-page" aria-label="v2 missing link"></a>
            </body></html>`,
        });
        const mockLinkChecker: LinkChecker = async (url) => {
            checkedTargets.push(url);
            return { url, statusCode: 404, ok: false, reason: 'HTTP 404' };
        };

        const res = await auditUrlHealth(
            'https://docs.example/guide',
            { checkSsl: false, checkBrokenLinks: true, maxLinksPerPage: 5 },
            { fetcher: mockFetcher, linkChecker: mockLinkChecker },
        );

        expect(res.isNoindex).toBe(true);
        expect(res.canonicalUrl).toBe('https://docs.example/v2/guide');
        expect(res.canonicalMismatch).toBe(true);
        expect(checkedTargets).toEqual(['https://docs.example/v2/missing-page']);
        expect(res.brokenLinks[0].anchorText).toBe('v2 missing link');
    });

    it('detects noindex via X-Robots-Tag header', async () => {
        const mockFetcher: TraceFetcher = async () => ({
            initialUrl: 'https://staging.example/',
            finalUrl: 'https://staging.example/',
            statusCode: 200,
            ok: true,
            redirectChain: [],
            redirectCount: 0,
            ttfbMs: 30,
            contentType: 'text/html',
            headers: { 'x-robots-tag': 'noindex, nofollow' },
            body: '<html><body>Staging</body></html>',
        });
        const res = await auditUrlHealth(
            'https://staging.example/',
            { checkSsl: false, checkBrokenLinks: false },
            { fetcher: mockFetcher },
        );
        expect(res.isNoindex).toBe(true);
        expect(res.sslChecked).toBe(false);
    });
});

describe('MCP Express server', () => {
    it('serves readiness probe, lists tools, and never charges on error', async () => {
        const chargeFn = vi.fn(async () => undefined);
        const failFetcher: TraceFetcher = async () => {
            throw new Error('ECONNREFUSED');
        };
        const app = createExpressApp({ fetcher: failFetcher, chargeFn });
        const server = app.listen(0);
        try {
            const { port } = server.address() as AddressInfo;
            const probe = await fetch(`http://127.0.0.1:${port}/`, {
                headers: { 'x-apify-container-server-readiness-probe': '1' },
            });
            expect(probe.status).toBe(200);
            expect(await probe.text()).toBe('ok\n');

            const listRes = await fetch(`http://127.0.0.1:${port}/mcp`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
                body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
            });
            const listText = await listRes.text();
            expect(listText).toContain('check_url_health_ssl');
            expect(listText).toContain('audit_broken_links');
            expect(listText).toContain('batch_check_urls');

            const callRes = await fetch(`http://127.0.0.1:${port}/mcp`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
                body: JSON.stringify({
                    jsonrpc: '2.0',
                    id: 2,
                    method: 'tools/call',
                    params: { name: 'check_url_health_ssl', arguments: { url: 'https://down.example' } },
                }),
            });
            expect(await callRes.text()).toContain('not charged');
            expect(chargeFn).not.toHaveBeenCalled();
        } finally {
            server.close();
        }
    });
});
