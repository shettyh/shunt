import { expect, test } from '@playwright/test';
import {
  ConsoleAssertionController,
  ConsoleCluster,
  ConsoleNavSectionLabel,
  assertLightAndDarkThemes,
  assertNoHorizontalOverflow,
  assertResponsiveViewports,
  attachConsoleAssertions,
  loginInBrowser,
  logoutInBrowser,
  navigateSection,
} from '../helpers/console_cluster.js';

const EPHEMERAL_TOML = [
  '[server]',
  'listen = "127.0.0.1:0"',
  'drain_timeout_ms = 5000',
  '',
  '[admin]',
  'enabled = true',
  'listen = "127.0.0.1:0"',
  'ui = false',
  '',
  '[[plugins]]',
  'name = "request-id"',
].join('\n');

test.describe('01: Onboarding, Login, RBAC, Command Palette, Themes & Responsive Shell', () => {
  let cluster: ConsoleCluster | null = null;
  let guards: ConsoleAssertionController | null = null;

  test.afterEach(async () => {
    try {
      guards?.assertClean();
    } finally {
      guards?.detach();
      guards = null;
      if (cluster) {
        await cluster.stop();
        cluster = null;
      }
    }
  });

  test('completes 3-step onboarding with live node, validates login/RBAC, command palette, themes, and responsive layout', async ({
    page,
  }) => {
    cluster = await ConsoleCluster.start();
    guards = attachConsoleAssertions(page);

    // -------------------------------------------------------------------------
    // 1. Fresh SetupWizard 3-Step Onboarding + Live Node Enrollment
    // -------------------------------------------------------------------------
    await page.goto(cluster.baseUrl);
    await expect(page.getByRole('heading', { name: 'Create administrator account' })).toBeVisible();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await expect(page.locator('body')).toHaveCSS('background-color', 'rgb(245, 245, 246)');

    const continueBtn = page.getByRole('button', { name: 'Continue' });
    await expect(continueBtn).toBeDisabled();

    // Short password (<8 chars) keeps Continue disabled
    await page.locator('input[type="email"]').fill('admin@acme.test');
    await page.locator('input[type="password"]').fill('short12');
    await expect(page.getByText('(8+ characters)')).toBeVisible();
    await expect(continueBtn).toBeDisabled();

    // Valid password enables Argon2id ready + Continue
    await page.locator('input[type="password"]').fill('SuperSecret123!');
    await expect(page.getByText('(Argon2id ready)')).toBeVisible();
    await expect(continueBtn).toBeEnabled();
    await continueBtn.click();

    // Step 2: Cluster setup + Import shunt.toml toggle
    await expect(page.getByRole('heading', { name: 'Create your first cluster' })).toBeVisible();
    await page.getByRole('button', { name: /Import shunt\.toml/ }).click();
    const tomlTextarea = page.locator('textarea');
    await expect(tomlTextarea).toBeVisible();

    await page.getByRole('button', { name: /Start Fresh/ }).click();
    await expect(tomlTextarea).toBeHidden();

    // Import minimal 127.0.0.1:0 topology so real shunt node binds ephemeral ports cleanly
    await page.getByRole('button', { name: /Import shunt\.toml/ }).click();
    await tomlTextarea.fill(EPHEMERAL_TOML);
    await page.getByRole('button', { name: 'Initialize Console' }).click();

    // Step 3: Control plane ready + ConnectCommandBox tabs + real shunt node enrollment
    await expect(
      page.getByRole('heading', { name: 'Connect your first node (optional)' }),
    ).toBeVisible();
    await expect(page.getByText('Control plane ready')).toBeVisible();

    await page.getByRole('tab', { name: 'cargo run' }).click();
    await expect(page.locator('pre.code-block')).toContainText('cargo run -p shunt-cli -- run');
    await page.getByRole('tab', { name: 'Docker' }).click();
    await expect(page.locator('pre.code-block')).toContainText('docker run');
    await page.getByRole('tab', { name: 'shunt CLI' }).click();

    const cmdText = await page.locator('pre.code-block').innerText();
    const tokenMatch = /SHUNT_NODE_TOKEN="([^"]+)"/.exec(cmdText);
    expect(tokenMatch, `Expected SHUNT_NODE_TOKEN in ConnectCommandBox:\n${cmdText}`).not.toBeNull();
    const bootstrapToken = tokenMatch![1];

    const node = await cluster.spawnNode({
      clusterSlug: 'prod-us',
      token: bootstrapToken,
      nodeName: 'e2e-node-1',
      labels: { ring: 'stable', region: 'us-east-1' },
    });
    expect(node.proxyUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);

    // Step 3 polls GET /nodes every 2s and updates CTA to "Open Shunt Console"
    await expect(page.getByText(/1 node connected \(e2e-node-1\)/)).toBeVisible({
      timeout: 15_000,
    });
    await page.getByRole('button', { name: 'Open Shunt Console' }).click();

    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
    await expect(page.locator('aside').first()).toContainText('acme-eng');

    await navigateSection(page, 'Fleet');
    await expect(page.getByRole('heading', { name: 'Fleet' })).toBeVisible();
    await expect(page.getByText('e2e-node-1')).toBeVisible();
    await expect(page.getByText('Synced')).toBeVisible({ timeout: 15_000 });

    // -------------------------------------------------------------------------
    // 2. LoginScreen: Logout -> Invalid Credentials (401) -> Valid Login
    // -------------------------------------------------------------------------
    await logoutInBrowser(page);

    await guards.allowHttpErrors([401], async () => {
      await page.getByPlaceholder('admin@company.com').fill('admin@acme.test');
      await page.getByPlaceholder('••••••••').fill('WrongPassword!');
      await page.getByRole('button', { name: 'Sign in' }).click();
      await expect(page.getByText('invalid email or password')).toBeVisible();
    });

    await page.getByPlaceholder('••••••••').fill('SuperSecret123!');
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();

    // -------------------------------------------------------------------------
    // 3. RBAC: Create developer & auditor users and verify 403/200 enforcement
    // -------------------------------------------------------------------------
    await navigateSection(page, 'Security');
    await expect(page.getByRole('heading', { name: 'Security' })).toBeVisible();
    await page.getByRole('tab', { name: /Team/ }).click();

    const createMember = async (
      displayName: string,
      email: string,
      password: string,
      role: 'developer' | 'auditor',
    ) => {
      await page.getByRole('button', { name: 'Add user' }).click();
      await expect(page.getByRole('heading', { name: /Add member to/ })).toBeVisible();
      const modalForm = page.locator('form');
      await modalForm.locator('input').nth(0).fill(displayName);
      await modalForm.locator('input[type="email"]').fill(email);
      await modalForm.locator('input[type="password"]').fill(password);
      await modalForm.locator('select').selectOption(role);
      await page.getByRole('button', { name: 'Create User' }).click();
      await expect(page.getByText(email, { exact: true })).toBeVisible();
    };

    await createMember('Dev User', 'dev@acme.test', 'DevSecret123!', 'developer');
    await createMember('Auditor User', 'auditor@acme.test', 'AudSecret123!', 'auditor');

    // Developer session: Overview/Security background audit probes return 403, mutations return 403
    await logoutInBrowser(page);
    await guards.allowHttpErrors([403], async () => {
      await loginInBrowser(page, cluster!.baseUrl, 'dev@acme.test', 'DevSecret123!', guards ?? undefined);
      await expect(page.locator('aside').first()).toContainText('developer');

      await navigateSection(page, 'Releases');
      await expect(page.getByRole('heading', { name: 'Releases' })).toBeVisible();
      await page.getByRole('button', { name: 'Publish release' }).click();
      await expect(page.getByRole('heading', { name: /Publish Release/ })).toBeVisible();
      await page.getByRole('button', { name: 'Publish & Roll Out' }).click();
      await expect(page.getByText(/missing required permission/i).first()).toBeVisible();
      await page.keyboard.press('Escape');

      const devMutateStatus = await page.evaluate(async () => {
        const res = await fetch('/api/v1/clusters/prod-us/resources/route/forbidden-dev', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            spec: { id: 'forbidden-dev', path_prefix: '/forbidden-dev', upstream: 'none' },
          }),
        });
        return res.status;
      });
      expect(devMutateStatus).toBe(403);
    });

    // Auditor session: Audit Log read + Verify chain succeed (200), mutations return 403
    await logoutInBrowser(page);
    await guards.allowHttpErrors([403], async () => {
      await loginInBrowser(page, cluster!.baseUrl, 'auditor@acme.test', 'AudSecret123!', guards ?? undefined);
      await expect(page.locator('aside').first()).toContainText('auditor');

      await navigateSection(page, 'Security');
      await page.getByRole('tab', { name: /Audit Log/ }).click();
      await page.getByRole('button', { name: 'Verify chain' }).click();
      await expect(page.getByText(/Cryptographic hash chain verified across/)).toBeVisible();

      const audMutateStatus = await page.evaluate(async () => {
        const res = await fetch('/api/v1/clusters/prod-us/revisions:publish', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ring_selector: '*', notes: 'unauthorized' }),
        });
        return res.status;
      });
      expect(audMutateStatus).toBe(403);
    });

    // Log back in as super_admin and assert zero HTTP errors going forward
    await logoutInBrowser(page);
    await loginInBrowser(page, cluster.baseUrl, 'admin@acme.test', 'SuperSecret123!', guards);

    // -------------------------------------------------------------------------
    // 4. Command Palette (ControlOrMeta+K) + Light/Dark Themes & Persistence
    // -------------------------------------------------------------------------
    await page.keyboard.press('ControlOrMeta+k');
    const paletteInput = page.getByPlaceholder('Jump to AI Gateway, models, fleet, or actions…');
    await expect(paletteInput).toBeVisible();
    await paletteInput.fill('Fleet');
    await page.keyboard.press('Enter');
    await expect(page.getByRole('heading', { name: 'Fleet' })).toBeVisible();

    await page.keyboard.press('ControlOrMeta+k');
    await expect(paletteInput).toBeVisible();
    await paletteInput.fill('Switch Theme');
    await page.keyboard.press('Enter');
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');

    const storedTheme = await page.evaluate(() =>
      window.localStorage.getItem('shunt_console_theme'),
    );
    expect(storedTheme).toBe('dark');

    // Theme persists across full page reload
    await page.reload();
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await expect(page.locator('body')).toHaveCSS('background-color', 'rgb(11, 11, 13)');

    // Verify Light & Dark computed colors + contrast across core sections
    const desktopSections: ConsoleNavSectionLabel[] = [
      'Overview',
      'AI Gateway',
      'MCP Gateway',
      'HTTP Routes',
      'Fleet',
      'Releases',
      'Security',
    ];
    for (const sec of desktopSections) {
      await navigateSection(page, sec);
      await assertLightAndDarkThemes(page);
    }

    // -------------------------------------------------------------------------
    // 5. Desktop Compact Rail (1440x900) & Mobile Drawer + Overflow (390x844)
    // -------------------------------------------------------------------------
    await page.setViewportSize({ width: 1440, height: 900 });
    const desktopAside = page.locator('aside').first();
    await expect(desktopAside).toBeVisible();
    const expandedBox = await desktopAside.boundingBox();
    expect(expandedBox).not.toBeNull();
    expect(expandedBox!.width).toBeGreaterThanOrEqual(200);

    await page.getByRole('button', { name: 'Compact rail' }).click();
    await expect
      .poll(async () => (await desktopAside.boundingBox())?.width ?? 999)
      .toBeLessThanOrEqual(64);
    const railPref = await page.evaluate(() => window.localStorage.getItem('shunt_console_rail'));
    expect(railPref).toBe('collapsed');

    await page.locator('button[title="Expand sidebar"]').click();
    await expect
      .poll(async () => (await desktopAside.boundingBox())?.width ?? 0)
      .toBeGreaterThanOrEqual(200);

    // Responsive check + mobile hamburger drawer navigation in both themes
    await assertResponsiveViewports(page, async (vp) => {
      if (vp !== 'mobile') return;

      for (const themeMode of ['light', 'dark'] as const) {
        // Set theme via mobile drawer theme button
        const mobileBar = page.locator('div.flex.lg\\:hidden').first();
        await mobileBar.locator('button').first().click();
        const mobileDrawer = page.locator('div.fixed.inset-0.z-50.lg\\:hidden aside');
        await expect(mobileDrawer).toBeVisible();

        const mobileThemeBtn = mobileDrawer.locator('button[title^="Theme:"]');
        for (let i = 0; i < 3; i += 1) {
          const cur = await page.evaluate(() =>
            document.documentElement.getAttribute('data-theme'),
          );
          if (cur === themeMode) break;
          await mobileThemeBtn.click();
        }
        await expect(page.locator('html')).toHaveAttribute('data-theme', themeMode);

        // Close drawer by navigating to AI Gateway, then test navigating more sections
        await mobileDrawer.getByRole('button', { name: 'AI Gateway', exact: true }).click();
        await expect(mobileDrawer).toBeHidden();
        await expect(page.getByRole('heading', { name: 'AI Gateway' })).toBeVisible();
        await assertNoHorizontalOverflow(page, `mobile ${themeMode} AI Gateway`);

        await navigateSection(page, 'Security');
        await expect(page.getByRole('heading', { name: 'Security' })).toBeVisible();
        await assertNoHorizontalOverflow(page, `mobile ${themeMode} Security`);

        await navigateSection(page, 'Overview');
        await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
        await assertNoHorizontalOverflow(page, `mobile ${themeMode} Overview`);
      }
    });

    guards.assertClean();
  });
});
