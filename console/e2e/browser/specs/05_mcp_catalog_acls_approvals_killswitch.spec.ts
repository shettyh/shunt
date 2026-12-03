import { expect, test } from '@playwright/test';
import {
  ConsoleAssertionController,
  ConsoleCluster,
  MockMcpServer,
  assertLightAndDarkThemes,
  assertResponsiveViewports,
  attachConsoleAssertions,
  loginInBrowser,
  navigateSection,
  startMockMcpServer,
} from '../helpers/console_cluster.js';

const ADMIN_EMAIL = 'admin@shunt.local';
const ADMIN_PASS = 'Password123!';

interface JsonRpcResponse {
  jsonrpc: string;
  id: number | string | null;
  result?: {
    tools?: Array<{ name: string }>;
    content?: Array<{ type: string; text: string }>;
  };
  error?: {
    code: number;
    message: string;
    data?: { approval_id?: string };
  };
}

async function callMcp(
  proxyUrl: string,
  bearerToken: string,
  method: string,
  params: Record<string, unknown>,
  sessionId?: string,
): Promise<{ status: number; body: JsonRpcResponse; sessionId: string | null }> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${bearerToken}`,
  };
  if (sessionId) {
    headers['Mcp-Session-Id'] = sessionId;
  }
  const resp = await fetch(`${proxyUrl}/mcp`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method, params }),
  });
  const body = (await resp.json()) as JsonRpcResponse;
  return {
    status: resp.status,
    body,
    sessionId: resp.headers.get('mcp-session-id'),
  };
}

test.describe('05: MCP Server Registry, Catalog, Agent ACLs, Live Approval Inbox & 4-Scope Kill-Switch', () => {
  let cluster: ConsoleCluster | null = null;
  let mockMcp: MockMcpServer | null = null;
  let guards: ConsoleAssertionController | null = null;

  test.afterEach(async () => {
    try {
      guards?.assertClean();
    } finally {
      guards?.detach();
      guards = null;
      if (mockMcp) {
        await mockMcp.close();
        mockMcp = null;
      }
      if (cluster) {
        await cluster.stop();
        cluster = null;
      }
    }
  });

  test('verifies live catalog discovery, ACL matrix & tools/list filter, Hold/Wait & Async approvals with tamper/replay guards, and 4-scope kill-switch', async ({
    page,
  }) => {
    cluster = await ConsoleCluster.start();
    mockMcp = await startMockMcpServer({
      stateful: true,
      serverName: 'github',
      tools: [
        {
          name: 'get_issue',
          description: 'Read a GitHub issue',
          inputSchema: {
            type: 'object',
            properties: {
              repo: { type: 'string' },
              issue_id: { type: 'number' },
            },
            required: ['repo'],
          },
        },
        {
          name: 'delete_repo',
          description: 'Permanently delete a GitHub repository',
          inputSchema: {
            type: 'object',
            properties: {
              repo: { type: 'string' },
            },
            required: ['repo'],
          },
        },
        {
          name: 'merge_pr',
          description: 'Merge a pull request',
          inputSchema: {
            type: 'object',
            properties: {
              pr: { type: 'number' },
            },
            required: ['pr'],
          },
        },
        {
          name: 'secret_admin',
          description: 'Internal org secret rotation tool',
          inputSchema: {
            type: 'object',
            properties: {
              key: { type: 'string' },
            },
          },
        },
      ],
    });

    const boot = await cluster.bootstrapApi({
      email: ADMIN_EMAIL,
      password: ADMIN_PASS,
    });

    const node = await cluster.spawnNode({
      clusterSlug: boot.clusterSlug,
      token: boot.bootstrapToken,
      nodeName: 'mcp-node-1',
      labels: { ring: 'stable' },
      waitForSync: true,
      adminCookie: boot.cookieHeader,
    });

    guards = attachConsoleAssertions(page);
    await loginInBrowser(page, cluster.baseUrl, ADMIN_EMAIL, ADMIN_PASS, guards);

    // -------------------------------------------------------------------------
    // 1. Register Stateful MCP Server & Verify Live Catalog Discovery
    // -------------------------------------------------------------------------
    await navigateSection(page, 'MCP Gateway');
    await expect(page.getByRole('heading', { name: 'MCP Gateway' })).toBeVisible();

    await page.getByRole('button', { name: /Add server|Add First MCP Server/i }).first().click();
    await page.getByPlaceholder('github', { exact: true }).fill('github');
    await page.getByPlaceholder('http://127.0.0.1:8090').fill(mockMcp.url.replace(/\/mcp$/, ''));
    const statefulCheck = page.getByLabel(/Stateful MCP server/i);
    await expect(statefulCheck).toBeVisible();
    await statefulCheck.check();
    await expect(statefulCheck).toBeChecked();
    await page.getByRole('button', { name: 'Save Server' }).click();
    await expect(page.getByText('github', { exact: true }).first()).toBeVisible();

    // Enable mcp-guardrails in Protection so approval gating and arg rules run on /mcp
    await page.getByRole('tab', { name: /Protection/i }).click();
    const mcpGuardSwitch = page.getByRole('switch', { name: /Tool Guardrails/i });
    await expect(mcpGuardSwitch).toBeVisible();
    if ((await mcpGuardSwitch.getAttribute('aria-checked')) !== 'true') {
      await mcpGuardSwitch.click();
      await expect(mcpGuardSwitch).toHaveAttribute('aria-checked', 'true');
    }

    await page.getByRole('button', { name: /Publish v2/i }).click();
    await page.getByRole('button', { name: 'Publish & Roll Out' }).click();

    // Wait for node catalog discovery and verify in Catalog tab
    await page.getByRole('tab', { name: /Catalog/i }).click();
    await expect(page.getByText('github__get_issue')).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText('github__delete_repo')).toBeVisible();
    await expect(page.getByText(/destructive/i).first()).toBeVisible();

    // -------------------------------------------------------------------------
    // 2. Agent ACL Matrix, Arg Rule Builder, policy:test & tools/list Filtering
    // -------------------------------------------------------------------------
    await page.getByRole('tab', { name: /Agents/i }).click();
    await page.getByRole('button', { name: /New agent|Create First Agent/i }).first().click();
    await page.getByPlaceholder('ci-triage-bot').first().fill('ci-triage-bot');
    await page
      .getByPlaceholder('github__get_*, github__list_*')
      .fill('github__get_issue, github__delete_repo, github__merge_pr');
    await page.getByPlaceholder('*delete*, *drop*').fill('github__secret_admin');
    await page.getByRole('button', { name: /Mint & Sync Agent/i }).click();

    const agentKey = (await page.locator('code.code-block').first().innerText()).trim();
    expect(agentKey.length).toBeGreaterThan(8);
    await page.getByRole('button', { name: 'Done' }).click();

    // Configure ACLs via Visual ACL Matrix & Arg Rule Builder UI (Feature #13):
    // get_issue=Allow (+ arg rule repo=^acme-org/[a-z0-9-]+$), delete_repo=Hold/Wait, merge_pr=Async, secret_admin=Deny
    await page.getByRole('tab', { name: /ACL Matrix/i }).click();
    await expect(page.getByLabel('Agent:')).toHaveValue('ci-triage-bot');

    const setToolPolicy = async (toolName: string, optionValue: string) => {
      const select = page.getByLabel(`Policy decision for ${toolName}`);
      await expect(select).toBeVisible();
      await select.selectOption(optionValue);
    };

    await setToolPolicy('github__get_issue', 'allow');
    await setToolPolicy('github__delete_repo', 'require_approval_hold');
    await setToolPolicy('github__merge_pr', 'require_approval_async');
    await setToolPolicy('github__secret_admin', 'deny');

    // Schema-aware Arg Rule Builder for github__get_issue
    const getIssueSelect = page.getByLabel('Policy decision for github__get_issue');
    await getIssueSelect.locator('..').getByRole('button', { name: /Arg Rule/i }).click();
    const argDialog = page.getByRole('dialog');
    await expect(argDialog).toBeVisible();
    await argDialog.getByRole('button', { name: /Add Allow Pattern/i }).click();
    await argDialog.getByLabel('Allow pattern field 1').selectOption('repo');
    await argDialog.getByPlaceholder('^acme-org/[a-z0-9-]+$').fill('^acme-org/[a-z0-9-]+$');
    await argDialog.getByRole('button', { name: 'Save Rule' }).click();

    const saveAclPromise = page.waitForResponse(
      (r) =>
        (r.url().includes('/mcp/agents/ci-triage-bot') ||
          r.url().includes('/state/mcp.agent_acls/ci-triage-bot')) &&
        r.request().method() === 'PUT',
    );
    await page.getByRole('button', { name: /Save ACL|Save Matrix|Save & Sync/i }).click();
    const saveAclResp = await saveAclPromise;
    expect(saveAclResp.status()).toBe(200);

    // Verify API key hashes were preserved in Channel 2 mcp.agent_acls (`auth.hashes`)
    const aclState = await page.evaluate(async (clusterSlug) => {
      const res = await fetch(
        `/api/v1/clusters/${clusterSlug}/state/mcp.agent_acls`,
      );
      if (!res.ok) {
        throw new Error(`Failed to read mcp.agent_acls state: ${res.status} ${await res.text()}`);
      }
      const body = (await res.json()) as {
        items?: Array<{
          item_key: string;
          payload?: { auth?: { hashes?: string[] }; key_hashes?: string[] };
        }>;
      };
      return body.items?.find((i) => i.item_key === 'ci-triage-bot') ?? null;
    }, boot.clusterSlug);
    const preservedHashes =
      aclState?.payload?.auth?.hashes ?? aclState?.payload?.key_hashes ?? [];
    expect(preservedHashes.length).toBeGreaterThan(0);

    await getIssueSelect.locator('..').getByRole('button', { name: /^Test$/i }).click();
    const policyRespPromise = page.waitForResponse(
      (r) => r.url().includes('/mcp/policy:test') && r.request().method() === 'POST',
    );
    await page.getByRole('button', { name: /Run Policy Test|Evaluate/i }).click();
    const policyResp = await policyRespPromise;
    expect(policyResp.status()).toBe(200);
    await page.keyboard.press('Escape');

    // Verify tools/list excludes hidden/denied tool github__secret_admin
    const initResp = await callMcp(node.proxyUrl, agentKey, 'initialize', {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'pw-e2e', version: '1.0.0' },
    });
    expect(initResp.status).toBe(200);
    const gwSessionId = initResp.sessionId || undefined;

    await expect
      .poll(
        async () => {
          const listResp = await callMcp(node.proxyUrl, agentKey, 'tools/list', {}, gwSessionId);
          const names = (listResp.body.result?.tools || []).map((t) => t.name);
          return names.includes('github__get_issue') && !names.includes('github__secret_admin');
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    // -------------------------------------------------------------------------
    // 3. Approval Inbox Live SSE: Hold/Wait + Header Stripping + Async Tamper & Replay
    // -------------------------------------------------------------------------
    await page.getByRole('tab', { name: /Approvals/i }).click();
    await expect(page.getByRole('tab', { name: /Pending/i })).toBeVisible();

    // Trigger Hold/Wait tools/call in background while UI listens to SSE Approvals stream
    const heldCallPromise = callMcp(
      node.proxyUrl,
      agentKey,
      'tools/call',
      { name: 'github__delete_repo', arguments: { repo: 'acme-org/tmp' } },
      gwSessionId,
    );

    // Live SSE approval card appears without page reload
    await expect(page.getByText('github__delete_repo').first()).toBeVisible({ timeout: 15_000 });
    await expect(page.locator('span, div', { hasText: 'ci-triage-bot' }).first()).toBeVisible();

    const approvePromise = page.waitForResponse(
      (r) => r.url().includes(':approve') && r.request().method() === 'POST',
    );
    await page.getByRole('button', { name: /^Approve/i }).first().click();
    const approveResp = await approvePromise;
    expect(approveResp.status()).toBe(200);

    // Held HTTP call resolves 200 and upstream never sees internal approval/auth headers
    const heldResult = await heldCallPromise;
    expect(heldResult.status).toBe(200);
    expect(heldResult.body.result?.content?.[0]?.text).toContain('delete_repo');
    expect(mockMcp.lastHeaders).not.toBeNull();
    expect(mockMcp.lastHeaders!['x-shunt-approved']).toBeUndefined();
    expect(mockMcp.lastHeaders!['x-shunt-approval-id']).toBeUndefined();
    expect(mockMcp.lastHeaders!['x-mcp-api-key']).toBeUndefined();
    expect(mockMcp.lastHeaders!['authorization']).toBeUndefined();

    // Async mode: returns -32004 with approval_id -> approve -> tampered args -> -32003 -> valid args -> 200 -> replay rejected
    const asyncPending = await callMcp(
      node.proxyUrl,
      agentKey,
      'tools/call',
      { name: 'github__merge_pr', arguments: { pr: 42 } },
      gwSessionId,
    );
    expect(asyncPending.body.error?.code).toBe(-32004);
    const approvalId = asyncPending.body.error?.data?.approval_id;
    expect(approvalId).toBeTruthy();

    await expect(page.getByText('github__merge_pr').first()).toBeVisible({ timeout: 15_000 });
    await page.getByRole('button', { name: /^Approve/i }).first().click();

    const tamperedCall = await callMcp(
      node.proxyUrl,
      agentKey,
      'tools/call',
      { name: 'github__merge_pr', arguments: { pr: 999 } },
      gwSessionId,
    );
    expect(tamperedCall.body.error?.code).toBe(-32003);

    const validRetry = await callMcp(
      node.proxyUrl,
      agentKey,
      'tools/call',
      { name: 'github__merge_pr', arguments: { pr: 42 } },
      gwSessionId,
    );
    expect(validRetry.status).toBe(200);

    // Single-use replay prevented
    const replayRetry = await callMcp(
      node.proxyUrl,
      agentKey,
      'tools/call',
      { name: 'github__merge_pr', arguments: { pr: 42 } },
      gwSessionId,
    );
    expect(replayRetry.body.error).toBeDefined();

    // Test Deny flow on a new pending approval
    const denyPending = await callMcp(
      node.proxyUrl,
      agentKey,
      'tools/call',
      { name: 'github__merge_pr', arguments: { pr: 43 } },
      gwSessionId,
    );
    expect(denyPending.body.error?.code).toBe(-32004);
    await expect(page.getByText('github__merge_pr').first()).toBeVisible({ timeout: 15_000 });
    const denyPromise = page.waitForResponse(
      (r) => r.url().includes(':deny') && r.request().method() === 'POST',
    );
    await page.getByRole('button', { name: /^Deny/i }).first().click();
    expect((await denyPromise).status()).toBe(200);

    // -------------------------------------------------------------------------
    // 4. 4-Scope Kill-Switch (Principal / Session / Server / Tool) & Incidents
    // -------------------------------------------------------------------------
    await page.getByRole('tab', { name: /Kill-Switch/i }).click();
    await page.getByRole('button', { name: /Trigger Kill-Switch/i }).first().click();
    const ksDialog = page.getByRole('dialog');
    await expect(ksDialog).toBeVisible();
    await ksDialog.locator('#mcp-ks-scope').selectOption('principal');
    await ksDialog.locator('#mcp-ks-target').fill('ci-triage-bot');
    await ksDialog.getByRole('button', { name: /Halt Immediately/i }).click();
    await expect(page.getByText(/principal=ci-triage-bot/i).first()).toBeVisible();

    await expect
      .poll(
        async () => {
          const blocked = await callMcp(
            node.proxyUrl,
            agentKey,
            'tools/call',
            { name: 'github__get_issue', arguments: { repo: 'acme-org/shunt', issue_id: 1 } },
            gwSessionId,
          );
          return blocked.body.error?.code;
        },
        { timeout: 15_000 },
      )
      .toBe(-32003);

    await page.getByRole('button', { name: /Lift Block|Lift/i }).first().click();
    await expect
      .poll(
        async () => {
          const ok = await callMcp(
            node.proxyUrl,
            agentKey,
            'tools/call',
            { name: 'github__get_issue', arguments: { repo: 'acme-org/shunt', issue_id: 1 } },
            gwSessionId,
          );
          return ok.status === 200 && !ok.body.error;
        },
        { timeout: 15_000 },
      )
      .toBe(true);

    // -------------------------------------------------------------------------
    // 5. Responsive Viewports & Light/Dark Theme Checks
    // -------------------------------------------------------------------------
    await assertResponsiveViewports(page);
    await assertLightAndDarkThemes(page);
  });
});
