import cors from 'cors';
import express, { type Express, type Request, type Response } from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { auditUrlHealth, type AuditDeps } from './auditor.js';
import { chargeEventSafe, type ChargeFn } from './billing.js';

export interface McpServerDeps extends AuditDeps {
    chargeFn?: ChargeFn;
}

export const TOOL_NAMES = [
    'check_url_health_ssl',
    'audit_broken_links',
    'batch_check_urls',
] as const;

function jsonResult(payload: Record<string, unknown>): CallToolResult {
    return {
        content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
        structuredContent: payload,
    };
}

function errorResult(message: string): CallToolResult {
    return {
        isError: true,
        content: [{ type: 'text', text: `Error (not charged): ${message}` }],
    };
}

export function createMcpServer(deps: McpServerDeps = {}): McpServer {
    const chargeFn = deps.chargeFn ?? chargeEventSafe;

    const server = new McpServer(
        { name: 'ssl-broken-link-auditor-mcp', version: '1.0.0' },
        { capabilities: { logging: {} } },
    );

    server.registerTool(
        'check_url_health_ssl',
        {
            description:
                'Checks HTTP status, multi-hop redirect chain, TTFB, live SSL/TLS certificate expiry, security headers score (0-100), canonical & noindex flags. Never charged on error.',
            inputSchema: {
                url: z.string().min(3).describe('Public URL or domain to inspect'),
                checkSsl: z.boolean().optional().default(true),
            },
        },
        async ({ url, checkSsl }) => {
            try {
                const res = await auditUrlHealth(url, { checkSsl, checkBrokenLinks: false }, deps);
                await chargeFn('url-health-checked', 1);
                return jsonResult(res as unknown as Record<string, unknown>);
            } catch (error) {
                return errorResult(error instanceof Error ? error.message : String(error));
            }
        },
    );

    server.registerTool(
        'audit_broken_links',
        {
            description:
                'Checks URL health + SSL/TLS + crawls extracted HTTP/HTTPS page links for 4xx/5xx broken targets. Never charged on error.',
            inputSchema: {
                url: z.string().min(3),
                maxLinksPerPage: z.number().int().min(1).max(100).optional().default(25),
            },
        },
        async ({ url, maxLinksPerPage }) => {
            try {
                const res = await auditUrlHealth(
                    url,
                    { checkSsl: true, checkBrokenLinks: true, maxLinksPerPage },
                    deps,
                );
                await chargeFn('url-health-checked', 1);
                if (res.linksChecked > 0) await chargeFn('broken-link-audit', 1);
                return jsonResult(res as unknown as Record<string, unknown>);
            } catch (error) {
                return errorResult(error instanceof Error ? error.message : String(error));
            }
        },
    );

    server.registerTool(
        'batch_check_urls',
        {
            description:
                'Bulk checks 2-20 public URLs for HTTP status, redirects, SSL validity, and security headers. Charged only for URLs that succeed.',
            inputSchema: {
                urls: z.array(z.string().min(3)).min(2).max(20),
                checkSsl: z.boolean().optional().default(true),
            },
        },
        async ({ urls, checkSsl }) => {
            const unique = Array.from(new Set(urls.map((u) => u.trim()).filter(Boolean))).slice(0, 20);
            const results = await Promise.all(
                unique.map(async (target) => {
                    try {
                        const r = await auditUrlHealth(target, { checkSsl, checkBrokenLinks: false }, deps);
                        await chargeFn('url-health-checked', 1);
                        return r;
                    } catch (error) {
                        return {
                            url: target,
                            error: error instanceof Error ? error.message : String(error),
                        };
                    }
                }),
            );
            return jsonResult({
                totalUrls: unique.length,
                successfulUrls: results.filter((r) => r.error === null).length,
                results,
            });
        },
    );

    return server;
}

export function createExpressApp(deps: McpServerDeps = {}): Express {
    const app = express();
    app.use(express.json({ limit: '1mb' }));
    app.use(cors({ origin: '*', exposedHeaders: ['Mcp-Session-Id'] }));

    app.get('/', (req: Request, res: Response) => {
        if (req.headers['x-apify-container-server-readiness-probe']) {
            res.status(200).send('ok\n');
            return;
        }
        res.status(200).json({
            name: 'ssl-broken-link-auditor-mcp',
            version: '1.0.0',
            status: 'ok',
            mcpPath: '/mcp',
            tools: TOOL_NAMES,
        });
    });

    app.post('/mcp', async (req: Request, res: Response) => {
        const server = createMcpServer(deps);
        try {
            const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
            await server.connect(transport);
            await transport.handleRequest(req, res, req.body);
            res.on('close', () => {
                transport.close().catch(() => undefined);
                server.close().catch(() => undefined);
            });
        } catch (error) {
            if (!res.headersSent) {
                res.status(500).json({
                    jsonrpc: '2.0',
                    error: { code: -32603, message: error instanceof Error ? error.message : 'Internal server error' },
                    id: null,
                });
            }
        }
    });

    app.get('/mcp', (_req: Request, res: Response) => {
        res.status(405).json({ jsonrpc: '2.0', error: { code: -32000, message: 'Method not allowed. Use POST /mcp.' }, id: null });
    });

    app.delete('/mcp', (_req: Request, res: Response) => {
        res.status(405).json({
            jsonrpc: '2.0',
            error: { code: -32000, message: 'Method not allowed. Stateless transport does not support session DELETE.' },
            id: null,
        });
    });

    return app;
}
