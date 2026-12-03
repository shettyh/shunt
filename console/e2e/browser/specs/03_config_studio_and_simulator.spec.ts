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

test.describe('03: Visual Config Studio, Listeners/TLS, Plugin Chain Builder, Import & Route Simulator', () => {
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

  test('exercises Topology Canvas, Listeners/TLS, ordered routes & reorder, PluginSchemaRegistry chain, import-toml, and Route Simulator', async ({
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

    await navigateSection(page, 'HTTP Routes');
    await expect(page.getByRole('heading', { name: 'HTTP Routes' })).toBeVisible();

    // -------------------------------------------------------------------------
    // 1. Upstreams, Listeners/TLS & Topology Graph Canvas
    // -------------------------------------------------------------------------
    await page.getByRole('tab', { name: /Upstreams/ }).click();
    await page.getByRole('button', { name: /New upstream/i }).click();
    await expect(page.getByRole('heading', { name: /New Upstream/i })).toBeVisible();
    await page.getByPlaceholder('orders-service').fill('echo-upstream');
    await page
      .locator('form')
      .locator('textarea, input[placeholder*="127.0.0.1"], input[placeholder*="http://"]')
      .first()
      .fill(mockEcho.url);
    await page.getByRole('button', { name: 'Save Upstream' }).click();
    await expect(page.getByText('echo-upstream', { exact: true }).first()).toBeVisible();

    // Listeners & TLS Manager
    await page.getByRole('tab', { name: /Listeners/i }).click();
    await expect(page.getByText('127.0.0.1:0').first()).toBeVisible();

    // Topology Canvas
    await page.getByRole('tab', { name: /Topology/i }).click();
    await expect(page.getByText('echo-upstream').first()).toBeVisible();

    // -------------------------------------------------------------------------
    // 2. Ordered Routes, route.shadowed Detection & Atomic Reorder
    // -------------------------------------------------------------------------
    await page.getByRole('tab', { name: /^Routes/ }).click();

    // Create broader prefix route first so it shadows the template route below it
    await page.getByRole('button', { name: /New route/i }).click();
    await page.getByPlaceholder('orders-api').fill('catch-all-api');
    await page.getByPlaceholder('/api').fill('/api');
    await page.getByRole('button', { name: 'Save Route' }).click();
    await expect(page.getByText('catch-all-api', { exact: true }).first()).toBeVisible();

    await page.getByRole('button', { name: /New route/i }).click();
    await page.getByPlaceholder('orders-api').fill('exact-orders');
    const matchKindSelect = page.locator('select').filter({ hasText: /template|prefix/i }).first();
    await matchKindSelect.selectOption({ label: 'Path Template' }).catch(async () => {
      await matchKindSelect.selectOption('path_template');
    });
    await page.getByPlaceholder('/api').fill('/api/orders/{order_id}');
    await page.getByRole('button', { name: 'Save Route' }).click();
    await expect(page.getByText('exact-orders', { exact: true }).first()).toBeVisible();

    // Expect shunt verify diagnostic for shadowed route
    await expect(page.getByText(/route\.shadowed/i).first()).toBeVisible();

    // Reorder exact-orders above catch-all-api (PUT .../routes:reorder)
    const reorderRespPromise = page.waitForResponse(
      (r) => r.url().includes('/routes:reorder') && r.request().method() === 'PUT',
    );
    const exactRow = page.locator('.row-item', { hasText: 'exact-orders' }).first();
    await exactRow.getByRole('button', { name: /Move up|Promote order/i }).click();
    const reorderResp = await reorderRespPromise;
    expect(reorderResp.status()).toBe(200);
    await expect(page.getByText('Verified').first()).toBeVisible();

    // -------------------------------------------------------------------------
    // 3. Schema-Driven Plugin Chain Builder (HookMask & Fast-Path Badges)
    // -------------------------------------------------------------------------
    const schemasRespPromise = page.waitForResponse(
      (r) => r.url().includes('/api/v1/plugins/schemas') && r.request().method() === 'GET',
    );
    await exactRow.getByRole('button', { name: /Edit/i }).click();
    const schemasResp = await schemasRespPromise;
    expect(schemasResp.status()).toBe(200);

    await page.getByRole('button', { name: /Add Plugin/i }).click();
    await page.getByRole('button', { name: /request-id/i }).click();
    await expect(page.getByText(/ON_REQUEST_HEADERS/i).first()).toBeVisible();
    await expect(page.getByText(/Fast-Path|Sync Zero-Alloc/i).first()).toBeVisible();

    await page.getByRole('button', { name: /Add Plugin/i }).click();
    await page.getByRole('button', { name: /^rate-limit\b/i }).click();
    await expect(page.getByText(/rate-limit/i).first()).toBeVisible();

    await page.getByRole('button', { name: 'Save Route' }).click();

    // -------------------------------------------------------------------------
    // 4. Route & Policy Simulator (POST .../simulate)
    // -------------------------------------------------------------------------
    await page.getByRole('tab', { name: /Simulator/i }).click();
    await page.getByPlaceholder('/api/orders/123').fill('/api/orders/94821');
    const simRespPromise = page.waitForResponse(
      (r) => r.url().includes(`/clusters/${boot.clusterSlug}/simulate`) && r.request().method() === 'POST',
    );
    await page.getByRole('button', { name: /Simulate/i }).click();
    const simResp = await simRespPromise;
    expect(simResp.status()).toBe(200);

    await expect(page.getByText('exact-orders').first()).toBeVisible();
    await expect(page.getByText('94821').first()).toBeVisible();
    await expect(page.getByText('echo-upstream').first()).toBeVisible();

    // -------------------------------------------------------------------------
    // 5. Lossless import-toml + Negative Invalid TOML Error Handling
    // -------------------------------------------------------------------------
    await page.getByRole('tab', { name: /Settings & TOML/i }).click();
    await page.getByRole('button', { name: /Import shunt\.toml/i }).click();
    const importTextarea = page.getByPlaceholder('Paste shunt.toml contents here…');
    await expect(importTextarea).toBeVisible();

    // Negative check: malformed TOML returns 400/422 RFC 9457 error cleanly
    await guards.allowHttpErrors([400, 422], async () => {
      await importTextarea.fill('[server\nbad_toml = [');
      const [badResp] = await Promise.all([
        page.waitForResponse(
          (r) =>
            r.url().includes(`/clusters/${boot.clusterSlug}/import-toml`) &&
            r.request().method() === 'POST',
        ),
        page.getByRole('button', { name: 'Import into Draft' }).click(),
      ]);
      expect([400, 422]).toContain(badResp.status());
      await expect(
        page.getByRole('dialog').getByText(/invalid shunt\.toml|TOML parse error/i).first(),
      ).toBeVisible();
    });

    const validImportToml = [
      '[server]',
      'listen = "127.0.0.1:0"',
      'drain_timeout_ms = 5000',
      '',
      '[admin]',
      'enabled = true',
      'listen = "127.0.0.1:0"',
      'ui = false',
      '',
      '[[upstreams]]',
      'name = "echo-upstream"',
      `endpoints = ["${mockEcho.url}"]`,
      '',
      '[[routes]]',
      'id = "imported-orders"',
      'path_template = "/v2/orders/{id}"',
      'upstream = "echo-upstream"',
    ].join('\n');

    await importTextarea.fill(validImportToml);
    await page.getByRole('button', { name: 'Import into Draft' }).click();
    await expect(page.getByText(/imported-orders/).first()).toBeVisible();

    // -------------------------------------------------------------------------
    // 6. Responsive Viewports & Light/Dark Theme Checks
    // -------------------------------------------------------------------------
    await assertResponsiveViewports(page);
    await assertLightAndDarkThemes(page);
  });
});
