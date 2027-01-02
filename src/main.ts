import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { Actor, log } from 'apify';
import { auditUrlHealth } from './auditor.js';
import { chargeEventSafe } from './billing.js';
import { createExpressApp, createMcpServer } from './mcpServer.js';

interface BatchActorInput {
    urls?: string[];
    checkSsl?: boolean;
    checkBrokenLinks?: boolean;
    maxLinksPerPage?: number;
    maxConcurrency?: number;
}

const useStdio =
    process.argv.includes('--stdio') ||
    process.env.MCP_TRANSPORT === 'stdio' ||
    (!process.env.APIFY_IS_AT_HOME &&
        !process.env.APIFY_TOKEN &&
        process.env.APIFY_META_ORIGIN !== 'STANDBY' &&
        process.env.MCP_SERVER_MODE !== '1' &&
        !process.stdin.isTTY &&
        !process.env.APIFY_LOCAL_STORAGE_DIR);

if (useStdio) {
    const mcpServer = createMcpServer();
    const transport = new StdioServerTransport();
    await mcpServer.connect(transport);
} else {
await Actor.init();

const isStandby =
    process.env.APIFY_META_ORIGIN === 'STANDBY' || process.env.MCP_SERVER_MODE === '1';

if (isStandby) {
    const app = createExpressApp();
    const port = process.env.APIFY_CONTAINER_PORT
        ? Number.parseInt(process.env.APIFY_CONTAINER_PORT, 10)
        : 3000;

    const server = app.listen(port, () => {
        log.info(`ssl-broken-link-auditor-mcp Standby MCP Server listening on port ${port} (/mcp)`);
    });

    const shutdown = () => {
        log.info('Shutting down Standby MCP Server...');
        server.close(() => process.exit(0));
    };

    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
} else {
    const input = (await Actor.getInput<BatchActorInput>()) ?? {};
    const urls = Array.from(
        new Set(
            (input.urls ?? ['https://apify.com', 'https://giangj.github.io/ai-stack-calc-web/'])
                .map((u) => u.trim())
                .filter(Boolean),
        ),
    ).slice(0, 100);
    const checkSsl = input.checkSsl ?? true;
    const checkBrokenLinks = input.checkBrokenLinks ?? true;
    const maxLinksPerPage = Math.min(100, Math.max(0, input.maxLinksPerPage ?? 20));
    const maxConcurrency = Math.min(10, Math.max(1, input.maxConcurrency ?? 5));

    log.info(`Auditing ${urls.length} URL(s) (ssl=${checkSsl}, brokenLinks=${checkBrokenLinks}, maxLinks=${maxLinksPerPage})`);

    let idx = 0;
    const worker = async () => {
        while (idx < urls.length) {
            const current = urls[idx++];
            try {
                const res = await auditUrlHealth(current, {
                    checkSsl,
                    checkBrokenLinks,
                    maxLinksPerPage,
                });
                await chargeEventSafe('url-health-checked', 1);
                if (checkBrokenLinks && res.linksChecked > 0) {
                    await chargeEventSafe('broken-link-audit', 1);
                }
                await Actor.pushData(res);
                log.info(`Audited ${res.finalUrl} -> HTTP ${res.statusCode}, SSL=${res.sslValid}, broken=${res.brokenLinkCount}/${res.linksChecked}`);
            } catch (error) {
                const message = error instanceof Error ? error.message : String(error);
                log.warning(`Failed URL (not charged): ${current} -> ${message}`);
                await Actor.pushData({ url: current, finalUrl: null, statusCode: null, error: message });
            }
        }
    };

    const workers = Array.from({ length: Math.min(maxConcurrency, urls.length) }, () => worker());
    await Promise.all(workers);

    await Actor.exit();
}
}
