import { execFileSync } from 'node:child_process';
import { expect, test } from '@playwright/test';
import {
  ConsoleAssertionController,
  ConsoleCluster,
  MockHttpEchoServer,
  MockLlmServer,
  MockMcpServer,
  assertLightAndDarkThemes,
  assertResponsiveViewports,
  attachConsoleAssertions,
  loginInBrowser,
  navigateSection,
  resolveConsoleBin,
  startMockHttpEcho,
  startMockLlmServer,
  startMockMcpServer,
} from '../helpers/console_cluster.js';

const ADMIN_EMAIL = 'admin@shunt.local';
const ADMIN_PASS = 'Password123!';

test.describe('06: Golden-Signal Overview, Trace Explorer, Cross-Pillar Waterfall & Audit Tamper Verification', () => {
  let cluster: ConsoleCluster | null = null;
  let mockEcho: MockHttpEchoServer | null = null;
  let mockLlm: MockLlmServer | null = null;
  let mockMcp: MockMcpServer | null = null;
  let guards: ConsoleAssertionController | null = null;

  test.afterEach(async () => {
    try {
      guards?.assertClean();
    } finally {
      guards?.detach();
      guards = null;
      await Promise.allSettled([
        mockEcho?.close() ?? Promise.resolve(),
        mockLlm?.close() ?? Promise.resolve(),
        mockMcp?.close() ?? Promise.resolve(),
      ]);
      mockEcho = null;
      mockLlm = null;
      mockMcp = null;
      if (cluster) {
        await cluster.stop();
        cluster = null;
      }
    }
  });

  test('verifies golden-signal overview, trace search/live tail/waterfall/cross-pillar session, security feed, and audit chain tamper detection', async ({
    page,
  }) => {
    cluster = await ConsoleCluster.start();
    mockEcho = await startMockHttpEcho();
    mockLlm = await startMockLlmServer();
    mockMcp = await startMockMcpServer({
      stateful: false,
      serverName: 'docs',
      tools: [
        {
          name: 'search_docs',
          description: 'Search docs',
          inputSchema: { type: 'object', properties: { q: { type: 'string' } } },
        },
      ],
    });

    const mcpOrigin = mockMcp.url.replace(/\/mcp$/, '');
    const topologyToml = [
      '[server]',
      'listen = "127.0.0.1:0"',
      'drain_timeout_ms = 5000',
      '',
      '[admin]',
      'enabled = true',
      'listen = "127.0.0.1:0"',
      'ui = false',
      '',
      '[telemetry]',
      'enabled = true',
      'backend = "otlp_http"',
      'service_name = "shunt-browser-e2e"',
      'batch_size = 1',
      'flush_interval_ms = 100',
      '',
      '[[plugins]]',
      'name = "otel-trace"',
      '',
      '[[plugins]]',
      'name = "request-id"',
      '',
      '[[plugins]]',
      'name = "metrics"',
      '',
      '[[upstreams]]',
      'name = "echo-upstream"',
      `endpoints = ["${mockEcho.url}"]`,
      '',
      '[[upstreams]]',
      'name = "llm-upstream"',
      `endpoints = ["${mockLlm.url}"]`,
      '',
      '[[upstreams]]',
      'name = "mcp-docs"',
      `endpoints = ["${mcpOrigin}"]`,
      '',
      '[[routes]]',
      'id = "echo-route"',
      'path_prefix = "/echo"',
      'upstream = "echo-upstream"',
      '',
      '[[routes]]',
      'id = "ai-gateway"',
      'path_prefix = "/v1"',
      'methods = ["GET", "POST"]',
      'upstream = "llm-upstream"',
      '',
      '[[routes.plugins]]',
      'name = "ai-model-router"',
      '[routes.plugins.config]',
      'max_body_bytes = 2097152',
      'auto_max_attempts = true',
      '[routes.plugins.config.models]',
      'gpt-4o = [{ provider = "openai", upstream = "llm-upstream", model = "gpt-4o" }]',
      '',
      '[[routes.plugins]]',
      'name = "ai-provider-adapter"',
      '[routes.plugins.config]',
      'response_headers = true',
      '[routes.plugins.config.providers.openai]',
      'dialect = "openai_compatible"',
      'auth = { type = "none" }',
      '',
      '[[routes.plugins]]',
      'name = "ai-usage-tracker"',
      '[routes.plugins.config]',
      'log_usage = true',
      '',
      '[[routes]]',
      'id = "mcp-gateway"',
      'path_prefix = "/mcp"',
      'methods = ["GET", "POST", "DELETE"]',
      'upstream = "mcp-docs"',
      '',
      '[[routes.plugins]]',
      'name = "mcp-router"',
      '[routes.plugins.config]',
      'namespace_separator = "__"',
      'server_name = "shunt-mcp-gateway"',
      '[routes.plugins.config.servers.docs]',
      'upstream = "mcp-docs"',
      'path = "/mcp"',
      'stateful = false',
      '',
      '[[routes.plugins]]',
      'name = "mcp-telemetry"',
      '[routes.plugins.config]',
      'log_calls = true',
      'inspect_tool_errors = true',
    ].join('\n');

    const boot = await cluster.bootstrapApi({
      email: ADMIN_EMAIL,
      password: ADMIN_PASS,
      importToml: topologyToml,
      autoPublish: true,
    });

    const node = await cluster.spawnNode({
      clusterSlug: boot.clusterSlug,
      token: boot.bootstrapToken,
      nodeName: 'obs-node-1',
      labels: { ring: 'stable' },
      waitForSync: true,
      adminCookie: boot.cookieHeader,
    });

    guards = attachConsoleAssertions(page);
    await loginInBrowser(page, cluster.baseUrl, ADMIN_EMAIL, ADMIN_PASS, guards);

    // Generate real HTTP + AI + MCP traffic sharing traceparent + x-shunt-session-id
    const traceId = '4bf92f3577b34da6a3ce929d0e0e4736';
    const sessionId = 'sess-e2e-cross-pillar-01';

    const echoResp = await fetch(`${node.proxyUrl}/echo/hello`, {
      headers: {
        traceparent: `00-${traceId}-00f067aa0ba902b7-01`,
        'x-shunt-session-id': sessionId,
      },
    });
    expect(echoResp.status).toBe(200);

    const aiResp = await fetch(`${node.proxyUrl}/v1/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        traceparent: `00-${traceId}-00f067aa0ba902b9-01`,
        'x-shunt-session-id': sessionId,
      },
      body: JSON.stringify({
        model: 'gpt-4o',
        stream: false,
        messages: [{ role: 'user', content: 'Summarize shunt docs' }],
      }),
    });
    expect(aiResp.status).toBe(200);
    expect(await aiResp.text()).toContain('mock-openai-ok');
    expect(mockLlm.requests.length).toBeGreaterThanOrEqual(1);

    const mcpResp = await fetch(`${node.proxyUrl}/mcp`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        traceparent: `00-${traceId}-00f067aa0ba902ba-01`,
        'x-shunt-session-id': sessionId,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'docs__search_docs', arguments: { q: 'shunt' } },
      }),
    });
    expect(mcpResp.status).toBe(200);
    expect(await mcpResp.text()).toContain('search_docs');
    expect(mockMcp.requests.length).toBeGreaterThanOrEqual(1);

    // -------------------------------------------------------------------------
    // 1. Golden-Signal Overview (15m - 30d Range Selector)
    // -------------------------------------------------------------------------
    await navigateSection(page, 'Overview');
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();

    for (const range of ['15m', '1h', '24h', '7d', '30d'] as const) {
      const summaryPromise = page.waitForResponse(
        (r) =>
          r.url().includes(`/metrics/summary`) &&
          (r.url().includes(`window=${range}`) || r.url().includes(`range=${range}`)),
      );
      await page.getByRole('tab', { name: range, exact: true }).click();
      const summaryResp = await summaryPromise;
      expect(summaryResp.status()).toBe(200);
    }

    const overviewText = await page.locator('main').innerText();
    expect(overviewText).not.toContain('NaN');

    // -------------------------------------------------------------------------
    // 2. Trace Explorer: Faceted Search, Live Tail SSE, Waterfall & Cross-Pillar
    // -------------------------------------------------------------------------
    await navigateSection(page, 'Traces');
    await expect(page.getByRole('heading', { name: 'Traces' })).toBeVisible();

    // Toggle Live Tail SSE on, wait until SSE stream is open, then issue a fresh request through shunt node
    await page.getByRole('button', { name: /Live Tail/i }).click();
    await expect(page.getByText('Live tail connected')).toBeVisible({ timeout: 10_000 });
    const liveTailResp = await fetch(`${node.proxyUrl}/echo/live-tail-check`, {
      headers: {
        traceparent: `00-${traceId}-00f067aa0ba902b8-01`,
        'x-shunt-session-id': sessionId,
      },
    });
    expect(liveTailResp.status).toBe(200);
    await expect(page.getByText(/\/echo\/live-tail-check/i).first()).toBeVisible({
      timeout: 15_000,
    });

    // Faceted search by session/trace
    const searchInput = page.getByPlaceholder(/Search trace|trace_id|session/i).first();
    await searchInput.fill(sessionId);
    await page.keyboard.press('Enter');

    // Open Per-Hook Microsecond Waterfall Drawer
    await page.locator('tbody tr').first().click();
    const traceDialog = page.getByRole('dialog');
    await expect(traceDialog).toBeVisible();
    await expect(traceDialog.getByText(/Waterfall|HookMask|µs|ms/i).first()).toBeVisible();
    await expect(traceDialog.getByText(/node node_/i).first()).toBeVisible();

    // Cross-Pillar AI + MCP Session View (mandatory: both AI turn and MCP call stitched)
    const crossPillarTab = traceDialog.getByRole('tab', { name: /Session|Cross-Pillar/i });
    await expect(crossPillarTab).toBeVisible();
    await crossPillarTab.click();
    await expect(traceDialog.getByText(/sess-e2e-cross-pil/i).first()).toBeVisible();
    await expect(traceDialog.getByText(/gpt-4o|ai-gateway|openai/i).first()).toBeVisible();
    await expect(traceDialog.getByText(/docs__search_docs|mcp-gateway/i).first()).toBeVisible();
    await page.keyboard.press('Escape');

    // -------------------------------------------------------------------------
    // 3. Security Audit Feed & admin_audit_log Verify Chain + Tamper Detection
    // -------------------------------------------------------------------------
    await navigateSection(page, 'Security');
    await expect(page.getByRole('heading', { name: 'Security' })).toBeVisible();

    await page.getByRole('tab', { name: /Security Events/i }).click();
    const secFeedResp = await page.evaluate(async () => {
      const r = await fetch('/api/v1/audit/security');
      return { status: r.status, text: await r.text() };
    });
    expect(secFeedResp.status).toBe(200);
    expect(secFeedResp.text).not.toContain('sk-shunt-');

    // Verify intact hash chain in UI and via CLI
    await page.getByRole('tab', { name: /Audit Log/i }).click();
    await page.getByRole('button', { name: 'Verify chain' }).click();
    await expect(page.getByText(/Cryptographic hash chain verified across/)).toBeVisible();

    const cliVerifyOut = execFileSync(
      resolveConsoleBin(),
      ['audit', 'verify', '--db', cluster.dbUrl],
      { encoding: 'utf8' },
    );
    expect(cliVerifyOut.toLowerCase()).toContain('verified');

    // Tamper row seq=1 in SQLite and verify UI reports tampering cleanly
    execFileSync('sqlite3', [
      cluster.dbPath,
      "UPDATE admin_audit_log SET action = 'tampered.action' WHERE seq = 1;",
    ]);
    await page.getByRole('button', { name: 'Verify chain' }).click();
    await expect(page.getByText(/Tampering detected at seq #1/)).toBeVisible();

    // -------------------------------------------------------------------------
    // 4. Responsive Viewports & Light/Dark Theme Checks Across Overview, Traces, Security
    // -------------------------------------------------------------------------
    for (const sec of ['Overview', 'Traces', 'Security'] as const) {
      await navigateSection(page, sec);
      await assertResponsiveViewports(page);
      await assertLightAndDarkThemes(page);
    }
  });
});
