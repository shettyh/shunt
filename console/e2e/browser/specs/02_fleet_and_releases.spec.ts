import fs from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import {
  ConsoleAssertionController,
  ConsoleCluster,
  MockHttpEchoServer,
  assertLightAndDarkThemes,
  assertResponsiveViewports,
  attachConsoleAssertions,
  loginInBrowser,
  navigateSection,
  startMockHttpEcho,
} from '../helpers/console_cluster.js';

const ADMIN_EMAIL = 'admin@shunt.local';
const ADMIN_PASS = 'Password123!';

test.describe('02: Fleet Inventory, Bootstrap Tokens, Canary Releases, Diff, Promote, Rollback & Export', () => {
  let cluster: ConsoleCluster | null = null;
  let mockEcho: MockHttpEchoServer | null = null;
  let guards: ConsoleAssertionController | null = null;

  test.afterEach(async () => {
    try {
      guards?.assertClean();
    } finally {
      guards?.detach();
      guards = null;
      if (mockEcho) {
        await mockEcho.close();
        mockEcho = null;
      }
      if (cluster) {
        await cluster.stop();
        cluster = null;
      }
    }
  });

  test('manages fleet nodes/labels/diagnostics, canary rollout, diff, promote, Channel-2-safe rollback, and TOML export', async ({
    page,
  }) => {
    cluster = await ConsoleCluster.start();
    mockEcho = await startMockHttpEcho();
    const boot = await cluster.bootstrapApi({
      email: ADMIN_EMAIL,
      password: ADMIN_PASS,
    });

    guards = attachConsoleAssertions(page);
    await loginInBrowser(page, cluster.baseUrl, ADMIN_EMAIL, ADMIN_PASS, guards);

    // -------------------------------------------------------------------------
    // 1. Create Bootstrap Tokens via Fleet UI & Enroll Canary + Stable Nodes
    // -------------------------------------------------------------------------
    await navigateSection(page, 'Fleet');
    await expect(page.getByRole('heading', { name: 'Fleet' })).toBeVisible();

    const mintUiBootstrapToken = async (
      tokenName: string,
      ringPreset: 'ring=canary' | 'ring=stable',
    ): Promise<string> => {
      await page.getByRole('button', { name: 'Connect node' }).click();
      await expect(page.getByRole('heading', { name: /Connect a Shunt node/ })).toBeVisible();
      const modalForm = page.locator('form');
      await modalForm.locator('input').nth(0).fill(tokenName);
      await modalForm.getByRole('button', { name: ringPreset, exact: true }).click();
      await modalForm.getByRole('button', { name: 'Generate Command' }).click();

      const pre = page.locator('pre.code-block');
      await expect(pre).toBeVisible();
      const cmdText = await pre.innerText();
      const match = /SHUNT_NODE_TOKEN="([^"]+)"/.exec(cmdText);
      expect(match, `Missing SHUNT_NODE_TOKEN in ${cmdText}`).not.toBeNull();
      await page.getByRole('button', { name: 'Done' }).click();
      return match![1];
    };

    const canaryToken = await mintUiBootstrapToken('canary-enroll', 'ring=canary');
    const stableToken = await mintUiBootstrapToken('stable-enroll', 'ring=stable');

    const canaryNode = await cluster.spawnNode({
      clusterSlug: boot.clusterSlug,
      token: canaryToken,
      nodeName: 'canary-node-1',
      labels: { ring: 'canary', region: 'us-east-1' },
      waitForSync: true,
      adminCookie: boot.cookieHeader,
    });

    const stableNode = await cluster.spawnNode({
      clusterSlug: boot.clusterSlug,
      token: stableToken,
      nodeName: 'stable-node-1',
      labels: { ring: 'stable', region: 'us-east-1' },
      waitForSync: true,
      adminCookie: boot.cookieHeader,
    });

    await page.getByRole('tab', { name: /Nodes/ }).click();
    await page.locator('button[title="Refresh"]').click();
    await expect(page.getByText('canary-node-1')).toBeVisible();
    await expect(page.getByText('stable-node-1')).toBeVisible();
    await expect(page.getByText('Synced')).toHaveCount(2);

    // Inspect node diagnostics panel (M1 aggregated upstream/cache diagnostics)
    const canaryRow = page.locator('.row-item', { hasText: 'canary-node-1' }).first();
    const diagBtn = canaryRow.getByRole('button', { name: /Diagnostics|Inspect/i });
    await diagBtn.click();
    await expect(page.getByText(/Upstreams|Runtime Diagnostics/i)).toBeVisible();
    await page.keyboard.press('Escape');

    // Edit labels on stable-node-1
    const stableRow = page.locator('.row-item', { hasText: 'stable-node-1' }).first();
    await stableRow.getByRole('button', { name: 'Labels' }).click();
    await expect(page.getByRole('heading', { name: /Edit labels · stable-node-1/ })).toBeVisible();
    await page
      .getByPlaceholder('ring=canary,region=us-east-1')
      .fill('ring=stable,region=us-east-1,az=us-east-1a');
    await page.getByRole('button', { name: 'Save Labels' }).click();
    await expect(page.getByText('az=us-east-1a')).toBeVisible();

    // -------------------------------------------------------------------------
    // 2. Populate Channel 2 State Before Rollout / Rollback
    // -------------------------------------------------------------------------
    await page.evaluate(async (clusterSlug) => {
      const keepRes = await fetch(`/api/v1/clusters/${clusterSlug}/state/ai.virtual_keys/vk-keep`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          value: {
            id: 'vk-keep',
            name: 'vk-keep',
            key_hashes: ['sha256:keep-hash'],
            enabled: true,
          },
        }),
      });
      if (!keepRes.ok) {
        throw new Error(`Failed to seed vk-keep: ${keepRes.status} ${await keepRes.text()}`);
      }

      const revRes = await fetch(
        `/api/v1/clusters/${clusterSlug}/state/ai.virtual_keys/vk-revoked`,
        {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            value: {
              id: 'vk-revoked',
              name: 'vk-revoked',
              key_hashes: ['sha256:revoked-hash'],
              enabled: false,
            },
          }),
        },
      );
      if (!revRes.ok) {
        throw new Error(`Failed to seed vk-revoked: ${revRes.status} ${await revRes.text()}`);
      }
    }, boot.clusterSlug);

    // -------------------------------------------------------------------------
    // 3. Configure Upstream + Canary Route, Publish ring=canary (v2)
    // -------------------------------------------------------------------------
    await page.evaluate(
      async ({ clusterSlug, upstreamUrl }) => {
        const upRes = await fetch(`/api/v1/clusters/${clusterSlug}/resources/upstream/echo-svc`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            spec: { name: 'echo-svc', endpoints: [upstreamUrl] },
          }),
        });
        if (!upRes.ok) {
          throw new Error(`Failed to create upstream: ${upRes.status} ${await upRes.text()}`);
        }

        const rtRes = await fetch(`/api/v1/clusters/${clusterSlug}/resources/route/canary-route`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            spec: {
              id: 'canary-route',
              path_prefix: '/canary-check',
              upstream: 'echo-svc',
            },
          }),
        });
        if (!rtRes.ok) {
          throw new Error(`Failed to create route: ${rtRes.status} ${await rtRes.text()}`);
        }
      },
      { clusterSlug: boot.clusterSlug, upstreamUrl: mockEcho.url },
    );

    await navigateSection(page, 'Releases');
    await expect(page.getByRole('heading', { name: 'Releases' })).toBeVisible();
    await expect(page.getByText('Unpublished draft changes').first()).toBeVisible();

    await page.getByRole('button', { name: 'Publish release' }).click();
    await expect(page.getByRole('heading', { name: 'Publish Release v2' })).toBeVisible();
    await page.getByRole('button', { name: 'ring=canary', exact: true }).click();
    await page
      .getByPlaceholder('e.g. Add OpenAI & Anthropic providers with smart fallback')
      .fill('Canary v2');
    await page.getByRole('button', { name: 'Publish & Roll Out' }).click();
    await expect(page.getByText('Canary v2')).toBeVisible();

    // Verify canary-node-1 serves /canary-check (200) while stable-node-1 stays on v1 (404)
    await expect
      .poll(async () => (await fetch(`${canaryNode.proxyUrl}/canary-check`)).status, {
        timeout: 15_000,
      })
      .toBe(200);
    const stableBeforePromote = await fetch(`${stableNode.proxyUrl}/canary-check`);
    expect(stableBeforePromote.status).toBe(404);

    // -------------------------------------------------------------------------
    // 4. Revision Diff Viewer (M1: GET .../revisions/2/diff?against=1)
    // -------------------------------------------------------------------------
    const v2Row = page.locator('.row-item', { hasText: 'Canary v2' }).first();
    await v2Row.getByRole('button', { name: 'Diff' }).click();
    await expect(page.getByText(/echo-svc/).first()).toBeVisible();
    await expect(page.getByText(/\/canary-check/).first()).toBeVisible();
    await page.keyboard.press('Escape');

    // -------------------------------------------------------------------------
    // 5. Promote v2 to * (POST .../revisions/2:promote)
    // -------------------------------------------------------------------------
    const promoteRespPromise = page.waitForResponse(
      (r) => r.url().includes('/revisions/2:promote') && r.request().method() === 'POST',
    );
    await v2Row.getByRole('button', { name: 'Promote to *' }).click();
    const promoteResp = await promoteRespPromise;
    expect(promoteResp.status()).toBe(200);

    await expect
      .poll(async () => (await fetch(`${stableNode.proxyUrl}/canary-check`)).status, {
        timeout: 15_000,
      })
      .toBe(200);

    // -------------------------------------------------------------------------
    // 6. Publish v3, then Rollback to v2 (Channel 2 State Untouched)
    // -------------------------------------------------------------------------
    await page.evaluate(async (clusterSlug) => {
      const rtRes = await fetch(`/api/v1/clusters/${clusterSlug}/resources/route/v3-only-route`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          spec: {
            id: 'v3-only-route',
            path_prefix: '/v3-only',
            upstream: 'echo-svc',
          },
        }),
      });
      if (!rtRes.ok) {
        throw new Error(`Failed to create v3 route: ${rtRes.status} ${await rtRes.text()}`);
      }
    }, boot.clusterSlug);

    await page.reload();
    await navigateSection(page, 'Releases');
    await page.getByRole('button', { name: 'Publish release' }).click();
    await page.getByRole('button', { name: '* (All Nodes)', exact: true }).click();
    await page
      .getByPlaceholder('e.g. Add OpenAI & Anthropic providers with smart fallback')
      .fill('All-nodes v3');
    await page.getByRole('button', { name: 'Publish & Roll Out' }).click();
    await expect(page.getByText('All-nodes v3')).toBeVisible();

    await expect
      .poll(async () => (await fetch(`${stableNode.proxyUrl}/v3-only`)).status, {
        timeout: 15_000,
      })
      .toBe(200);

    // Rollback to v2 and verify dialog/modal warning about Channel 2 policies
    let sawChannel2Warning = false;
    page.once('dialog', async (dialog) => {
      const msg = dialog.message();
      expect(msg).toMatch(/Virtual keys, MCP agent ACLs, and active kill-switches will NOT be reverted/i);
      sawChannel2Warning = true;
      await dialog.accept();
    });

    const rollbackRespPromise = page.waitForResponse(
      (r) => r.url().includes('/revisions/2:rollback') && r.request().method() === 'POST',
    );
    await v2Row.getByRole('button', { name: 'Rollback' }).click();

    // Support either native window.confirm or an M5 accessible confirmation modal
    const confirmModalBtn = page.getByRole('button', { name: /Confirm Rollback/i });
    if (!sawChannel2Warning && (await confirmModalBtn.isVisible().catch(() => false))) {
      await expect(
        page.getByText(/Virtual keys, MCP agent ACLs, and active kill-switches will NOT be reverted/i),
      ).toBeVisible();
      sawChannel2Warning = true;
      await confirmModalBtn.click();
    }

    const rollbackResp = await rollbackRespPromise;
    expect(rollbackResp.status()).toBe(200);
    expect(sawChannel2Warning).toBe(true);

    // Data plane reverts v3-only -> 404, while /canary-check stays 200
    await expect
      .poll(async () => (await fetch(`${stableNode.proxyUrl}/v3-only`)).status, {
        timeout: 15_000,
      })
      .toBe(404);
    expect((await fetch(`${stableNode.proxyUrl}/canary-check`)).status).toBe(200);

    // Channel 2 state (ai.virtual_keys) must remain 100% intact after rollback
    const ch2State = await page.evaluate(async (clusterSlug) => {
      const res = await fetch(`/api/v1/clusters/${clusterSlug}/state/ai.virtual_keys`);
      if (!res.ok) {
        throw new Error(`Failed to read ai.virtual_keys: ${res.status} ${await res.text()}`);
      }
      return (await res.json()) as {
        items: Array<{ item_key: string; payload: { enabled: boolean } }>;
      };
    }, boot.clusterSlug);
    const keepItem = ch2State.items.find((i) => i.item_key === 'vk-keep');
    const revokedItem = ch2State.items.find((i) => i.item_key === 'vk-revoked');
    expect(keepItem?.payload.enabled).toBe(true);
    expect(revokedItem?.payload.enabled).toBe(false);

    // -------------------------------------------------------------------------
    // 7. Export Canonical shunt.toml
    // -------------------------------------------------------------------------
    const downloadPromise = page.waitForEvent('download');
    await v2Row.locator('a[title="Download shunt.toml"]').click();
    const download = await downloadPromise;
    const dlPath = await download.path();
    expect(dlPath).not.toBeNull();
    const exportedToml = await fs.readFile(dlPath!, 'utf8');
    expect(exportedToml).toContain('[server]');
    expect(exportedToml).toContain('/canary-check');
    expect(exportedToml).not.toContain('sk-shunt-');

    // -------------------------------------------------------------------------
    // 8. Responsive Viewports & Light/Dark Theme Checks
    // -------------------------------------------------------------------------
    await navigateSection(page, 'Fleet');
    await assertResponsiveViewports(page);
    await assertLightAndDarkThemes(page);

    await navigateSection(page, 'Releases');
    await assertResponsiveViewports(page);
    await assertLightAndDarkThemes(page);
  });
});
