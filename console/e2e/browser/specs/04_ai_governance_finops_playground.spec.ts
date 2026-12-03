import { expect, test } from '@playwright/test';
import {
  ConsoleAssertionController,
  ConsoleCluster,
  MockLlmServer,
  assertLightAndDarkThemes,
  assertResponsiveViewports,
  attachConsoleAssertions,
  loginInBrowser,
  logoutInBrowser,
  navigateSection,
  startMockLlmServer,
} from '../helpers/console_cluster.js';

const ADMIN_EMAIL = 'admin@shunt.local';
const ADMIN_PASS = 'Password123!';

test.describe('04: AI Governance, Virtual Keys, RBAC Bounds, FinOps, Playground & Guardrails', () => {
  let cluster: ConsoleCluster | null = null;
  let mockLlm: MockLlmServer | null = null;
  let guards: ConsoleAssertionController | null = null;

  test.afterEach(async () => {
    try {
      guards?.assertClean();
    } finally {
      guards?.detach();
      guards = null;
      if (mockLlm) {
        await mockLlm.close();
        mockLlm = null;
      }
      if (cluster) {
        await cluster.stop();
        cluster = null;
      }
    }
  });

  test('verifies AI providers/models, virtual key rotation/revocation, team RBAC ceilings, budgets/pricing, FinOps exports, Playground, and Guardrails', async ({
    page,
  }) => {
    cluster = await ConsoleCluster.start();
    mockLlm = await startMockLlmServer();
    const boot = await cluster.bootstrapApi({
      email: ADMIN_EMAIL,
      password: ADMIN_PASS,
    });

    const node = await cluster.spawnNode({
      clusterSlug: boot.clusterSlug,
      token: boot.bootstrapToken,
      nodeName: 'ai-node-1',
      labels: { ring: 'stable' },
      waitForSync: true,
      adminCookie: boot.cookieHeader,
    });

    guards = attachConsoleAssertions(page);
    await loginInBrowser(page, cluster.baseUrl, ADMIN_EMAIL, ADMIN_PASS, guards);

    // -------------------------------------------------------------------------
    // 1. Add OpenAI & Anthropic Providers + Smart Fallback Model + Publish
    // -------------------------------------------------------------------------
    await navigateSection(page, 'AI Gateway');
    await expect(page.getByRole('heading', { name: 'AI Gateway' })).toBeVisible();

    const addProvider = async (presetName: string, secretName: string, secretVal: string) => {
      await page.getByRole('button', { name: /Add provider/i }).first().click();
      await page.getByPlaceholder(/Filter providers/i).fill(presetName);
      await page
        .getByRole('dialog')
        .getByRole('button', { name: new RegExp(presetName, 'i') })
        .first()
        .click();

      const drawerForm = page.locator('form').last();
      const slugInput = drawerForm
        .locator('label', { hasText: /^(Provider ID|Provider Slug|Slug)$/i })
        .locator('..')
        .locator('input')
        .first();
      await expect(slugInput).toBeVisible();
      if ((await slugInput.inputValue()) !== secretName) {
        await slugInput.fill(secretName);
      }

      const baseUrlInput = drawerForm
        .locator('label', { hasText: /Base Endpoint URL|Base URL/i })
        .locator('..')
        .locator('input')
        .first();
      await baseUrlInput.fill(mockLlm!.url);

      const apiKeyInput = drawerForm.getByPlaceholder(/sk-|secret:|env:/i).first();
      await apiKeyInput.fill(secretVal);
      await drawerForm.getByRole('button', { name: /Add Provider|Save Provider/i }).click();
    };

    await addProvider('OpenAI', 'openai', 'sk-test-openai-123');
    await addProvider('Anthropic', 'anthropic', 'sk-ant-test-123');

    await page.getByRole('tab', { name: /Models/i }).click();
    await page.getByRole('button', { name: /New model/i }).first().click();
    const modelDialog = page.getByRole('dialog');
    await expect(modelDialog).toBeVisible();
    await modelDialog.getByPlaceholder('smart', { exact: true }).fill('smart');
    await modelDialog.getByRole('button', { name: /Add target|Add fallback/i }).click();
    await modelDialog.getByRole('button', { name: 'Save Model Route' }).click();
    await expect(page.getByText('smart', { exact: true }).first()).toBeVisible();

    // Virtual Key Auth & Automatic Failover toggles are in Models & Routing -> Gateway Protection & Caching Pipeline
    const vkSwitch = page.getByRole('switch', { name: /Virtual Key/i }).first();
    await expect(vkSwitch).toBeVisible();
    if ((await vkSwitch.getAttribute('aria-checked')) !== 'true') {
      await vkSwitch.click();
      await expect(vkSwitch).toHaveAttribute('aria-checked', 'true');
    }

    const failoverSwitch = page.getByRole('switch', { name: /Automatic Failover/i }).first();
    await expect(failoverSwitch).toBeVisible();
    if ((await failoverSwitch.getAttribute('aria-checked')) !== 'true') {
      await failoverSwitch.click();
      await expect(failoverSwitch).toHaveAttribute('aria-checked', 'true');
    }

    await page.getByRole('button', { name: /Publish v2|Publish release/i }).first().click();
    await page.getByRole('button', { name: 'Publish & Roll Out' }).click();
    await expect(page.getByText(/Release v2|Published v2/i).first()).toBeVisible();

    // -------------------------------------------------------------------------
    // 2. Virtual Keys: Mint, One-Time Copy, :rotate Grace Window, :revoke
    // -------------------------------------------------------------------------
    await page.getByRole('tab', { name: /Virtual Keys/i }).click();
    await page.getByRole('button', { name: /New key|Mint key|Mint First Virtual Key/i }).first().click();
    const mintDialog = page.getByRole('dialog');
    await expect(mintDialog).toBeVisible();
    await mintDialog.getByPlaceholder('search-prod-key').fill('vk-ops-test');
    await mintDialog.getByRole('button', { name: /Mint & Sync Key/i }).click();

    await expect(page.getByText(/Virtual key .* is live/i)).toBeVisible();
    const keyText = await page.locator('code.code-block').first().innerText();
    expect(keyText.trim()).toMatch(/^sk-shunt-/);
    const originalKey = keyText.trim();
    await page.getByRole('button', { name: 'Done' }).click();

    // Verify minted key works against live shunt data plane
    await expect
      .poll(
        async () => {
          const resp = await fetch(`${node.proxyUrl}/v1/chat/completions`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${originalKey}`,
            },
            body: JSON.stringify({
              model: 'smart',
              messages: [{ role: 'user', content: 'ping' }],
            }),
          });
          return resp.status;
        },
        { timeout: 15_000 },
      )
      .toBe(200);

    // Rotate key with grace window -> both old and new keys work simultaneously
    const keyRow = page.locator('.row-item', { hasText: 'vk-ops-test' }).first();
    const rotatePromise = page.waitForResponse(
      (r) => r.url().includes(':rotate') && r.request().method() === 'POST',
    );
    await keyRow.getByRole('button', { name: /Rotate/i }).click();
    await page.getByRole('button', { name: /Rotate Secret|Confirm Rotate|Rotate Key/i }).click();
    const rotateResp = await rotatePromise;
    expect(rotateResp.status()).toBe(200);

    const rotatedKey = (await page.locator('code.code-block').first().innerText()).trim();
    expect(rotatedKey).toMatch(/^sk-shunt-/);
    expect(rotatedKey).not.toBe(originalKey);
    await page.getByRole('button', { name: 'Done' }).click();
    await expect(keyRow.getByText(/Grace/i).first()).toBeVisible();

    for (const k of [originalKey, rotatedKey]) {
      const resp = await fetch(`${node.proxyUrl}/v1/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${k}`,
        },
        body: JSON.stringify({
          model: 'smart',
          messages: [{ role: 'user', content: 'grace check' }],
        }),
      });
      expect(resp.status).toBe(200);
    }

    // Revoke key -> convergence badge + immediate 401 on data plane
    const revokePromise = page.waitForResponse(
      (r) => r.url().includes(':revoke') && r.request().method() === 'POST',
    );
    await keyRow.getByRole('button', { name: /Revoke/i }).click();
    await page.getByRole('button', { name: /Revoke Immediately/i }).click();
    const revokeResp = await revokePromise;
    expect(revokeResp.status()).toBe(200);

    await expect
      .poll(
        async () => {
          const resp = await fetch(`${node.proxyUrl}/v1/chat/completions`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${rotatedKey}`,
            },
            body: JSON.stringify({
              model: 'smart',
              messages: [{ role: 'user', content: 'after revoke' }],
            }),
          });
          return resp.status;
        },
        { timeout: 15_000 },
      )
      .toBe(401);

    // -------------------------------------------------------------------------
    // 3. RBAC Team Ceilings: Developer Oversized Key Issuance Rejected (403)
    // -------------------------------------------------------------------------
    await page.evaluate(async (orgSlug) => {
      const teamRes = await fetch(`/api/v1/orgs/${orgSlug}/teams/restricted-team`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'Restricted Team',
          budget_usd: 20,
          max_key_budget_usd: 10,
          allowed_models: ['gpt-4o-mini'],
        }),
      });
      if (!teamRes.ok) {
        throw new Error(
          `Failed to upsert restricted-team: ${teamRes.status} ${await teamRes.text()}`,
        );
      }

      const userRes = await fetch(`/api/v1/orgs/${orgSlug}/users`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: 'dev-ai@acme.test',
          display_name: 'Dev AI',
          password: 'DevPassword123!',
          role: 'developer',
          team_id: 'restricted-team',
        }),
      });
      if (!userRes.ok) {
        throw new Error(`Failed to create dev-ai user: ${userRes.status} ${await userRes.text()}`);
      }
    }, boot.orgSlug);

    await logoutInBrowser(page);
    await guards.allowHttpErrors([403], async () => {
      await loginInBrowser(page, cluster!.baseUrl, 'dev-ai@acme.test', 'DevPassword123!', guards ?? undefined);
      await navigateSection(page, 'AI Gateway');
      await page.getByRole('tab', { name: /Virtual Keys/i }).click();
      await page.getByRole('button', { name: /New key|Mint key|Mint First Virtual Key/i }).first().click();
      const devMintDialog = page.getByRole('dialog');
      await expect(devMintDialog).toBeVisible();
      await devMintDialog.getByPlaceholder('search-prod-key').fill('vk-too-big');
      const budgetInput = devMintDialog
        .locator('label', { hasText: /Hard Budget Cap/i })
        .locator('..')
        .locator('input')
        .first();
      await budgetInput.fill('500');
      const [oversizedResp] = await Promise.all([
        page.waitForResponse(
          (r) => r.url().includes('/virtual-keys') && r.request().method() === 'POST',
        ),
        devMintDialog.getByRole('button', { name: /Mint & Sync Key/i }).click(),
      ]);
      expect(oversizedResp.status()).toBe(403);
      await expect(devMintDialog.getByText(/403|ceiling|exceeds|forbidden|permission/i).first()).toBeVisible();
      await page.keyboard.press('Escape');
    });

    await logoutInBrowser(page);
    await loginInBrowser(page, cluster.baseUrl, ADMIN_EMAIL, ADMIN_PASS, guards);
    await navigateSection(page, 'AI Gateway');

    // -------------------------------------------------------------------------
    // 4. Org/Team Budgets, Pricing Catalog Import & FinOps Dashboard/Exports
    // -------------------------------------------------------------------------
    await page.getByRole('tab', { name: /Budgets/i }).click();
    await page.getByRole('button', { name: /Set Org Budget|Edit Org Budget|Configure/i }).first().click();
    const budgetDialog = page.getByRole('dialog');
    await expect(budgetDialog).toBeVisible();
    const budgetCapInput = budgetDialog.locator('input[type="number"]').first();
    await expect(budgetCapInput).toBeVisible();
    await budgetCapInput.fill('25');

    const saveBudgetPromise = page.waitForResponse(
      (r) =>
        (r.url().includes('/ai/budgets') || r.url().includes('/state/ai.budgets')) &&
        (r.request().method() === 'PUT' || r.request().method() === 'POST'),
    );
    await budgetDialog.getByRole('button', { name: /Save & Sync Budget|Save Budget|Save/i }).first().click();
    const saveBudgetResp = await saveBudgetPromise;
    expect(saveBudgetResp.status()).toBeLessThan(300);
    await expect(page.getByText(/ai\.budgets|Synced|nodes/i).first()).toBeVisible();
    await expect(page.getByText(/\$25/).first()).toBeVisible();

    await page.getByRole('tab', { name: /Pricing/i }).click();
    await page.getByRole('button', { name: /Import JSON/i }).first().click();
    const pricingDialog = page.getByRole('dialog');
    await expect(pricingDialog).toBeVisible();
    await pricingDialog
      .locator('textarea')
      .fill(
        JSON.stringify({
          'gpt-4o': { input_per_million_usd: 2.5, output_per_million_usd: 10.0 },
        }),
      );
    const importPricingPromise = page.waitForResponse(
      (r) => r.url().includes('/ai/pricing:import') && r.request().method() === 'POST',
    );
    await pricingDialog.getByRole('button', { name: /Import & Sync/i }).click();
    expect((await importPricingPromise).status()).toBe(200);
    await expect(page.getByText('gpt-4o').first()).toBeVisible();

    await page.getByRole('tab', { name: /FinOps/i }).click();
    await expect(page.getByText(/Spend|Requests|Saved/i).first()).toBeVisible();

    const csvDownloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /^CSV$|Export CSV/i }).click();
    const csvDownload = await csvDownloadPromise;
    expect(csvDownload.suggestedFilename()).toMatch(/\.csv$/);

    // -------------------------------------------------------------------------
    // 5. AI Playground (:run + Failover) & Guardrails Studio (guardrails:test)
    // -------------------------------------------------------------------------
    // Mint an active virtual key for the Playground since Virtual Key Auth is enabled on /v1
    const playgroundKey = await page.evaluate(
      async ({ orgSlug, clusterSlug }) => {
        const res = await fetch(`/api/v1/orgs/${orgSlug}/virtual-keys`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: 'vk-playground-active',
            cluster_slug: clusterSlug,
          }),
        });
        if (!res.ok) {
          throw new Error(`Failed to mint playground key: ${res.status} ${await res.text()}`);
        }
        const body = (await res.json()) as { plaintext_key: string };
        return body.plaintext_key;
      },
      { orgSlug: boot.orgSlug, clusterSlug: boot.clusterSlug },
    );

    await page.getByRole('tab', { name: /Playground/i }).click();
    await page.getByPlaceholder(/sk-shunt-/i).first().fill(playgroundKey);
    await page.locator('textarea').last().fill('Say hello');
    mockLlm.setFailureCount(1, 429);
    const playPromise = page.waitForResponse(
      (r) => r.url().includes('/ai/playground:run') && r.request().method() === 'POST',
    );
    await page.getByRole('button', { name: /Run Request|^Run$/i }).click();
    const playResp = await playPromise;
    expect(playResp.status()).toBe(200);
    await expect(page.getByText(/mock-anthropic-ok|mock-openai-ok/).first()).toBeVisible();

    await page.getByRole('tab', { name: /Guardrails/i }).click();
    await page
      .locator('textarea')
      .first()
      .fill('Contact alice@example.com with sk-live-secret12345678901234567890');
    const guardPromise = page.waitForResponse(
      (r) => r.url().includes('/ai/guardrails:test') && r.request().method() === 'POST',
    );
    await page.getByRole('button', { name: /Test Rules|Test Guardrails/i }).click();
    const guardResp = await guardPromise;
    expect(guardResp.status()).toBe(200);
    await expect(
      page.getByText('Verdict:').locator('..').getByText(/redact|block/i).first(),
    ).toBeVisible();

    // -------------------------------------------------------------------------
    // 6. Responsive Viewports & Light/Dark Theme Checks
    // -------------------------------------------------------------------------
    await assertResponsiveViewports(page);
    await assertLightAndDarkThemes(page);
  });
});
