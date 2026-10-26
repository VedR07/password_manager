/**
 * End-to-end scenario against the real Flask backend and the live HIBP API.
 * Also audits every network request made by the page to prove the privacy
 * boundary: only 5-character SHA-1 prefixes are sent for breach checks.
 */
import { expect, test } from '@playwright/test';

const PIN = '482915';
const FIRST_PASSWORD = 'Tr0ub4dor&3'; // famous example password — present in HIBP
const STRONG_PASSWORD = 'q7$Lw!Zp2#Nm8Rt^vB4k';
const shots = process.env.SCREENSHOT_DIR;

// The mobile test reuses the vault created by the first test.
test.describe.configure({ mode: 'serial' });

async function shot(page, name, fullPage = false) {
  if (shots) await page.screenshot({ path: `${shots}/${name}.png`, fullPage });
}

test('complete vault workflow', async ({ page, baseURL }) => {
  const requests = [];
  page.on('request', (req) => requests.push({ url: req.url(), method: req.method(), body: req.postData() }));
  const pageErrors = [];
  page.on('pageerror', (err) => pageErrors.push(err.message));
  await page.clock.install();

  // 1–3. Launch, onboarding, create PIN, vault opens.
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Welcome to Secure Password Vault' })).toBeVisible();
  await shot(page, '01-onboarding');
  await page.getByRole('button', { name: 'Create PIN' }).click();
  await page.getByLabel('New PIN').fill(PIN);
  await expect(page.getByText('PIN keyspace: 10')).toBeVisible();
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByLabel('Confirm PIN').fill(PIN);
  await page.getByRole('button', { name: 'Create encrypted vault' }).click();
  await expect(page.getByRole('heading', { name: 'Passwords', exact: true })).toBeVisible();
  await expect(page.getByText('Your vault is empty')).toBeVisible();

  // 4–13. Add a credential; live maths; local SHA-1; HIBP lookup.
  await page.getByRole('button', { name: 'Add password' }).first().click();
  const form = page.getByRole('dialog', { name: 'New Password' });
  await form.getByLabel('Title').fill('GitHub');
  await form.getByLabel('Website').fill('github.com');
  await form.getByLabel('Username').fill('octo-demo');
  await form.getByLabel('Password', { exact: true }).fill(FIRST_PASSWORD);
  await expect(form.getByText('N = 26 + 26 + 10 + 32 = 94')).toBeVisible();
  await expect(form.getByText('H = L · log₂N = 11 × log₂(94) =')).toContainText('72.10 bits');
  await form.getByRole('button', { name: /Show keyspace, collision and hash analysis/ }).click();
  await expect(form.locator('.formula-line.big', { hasText: 'K = 94' })).toContainText('5.06 × 10²¹');
  await expect(form.getByText('P(collision) ≈')).toBeVisible();
  await expect(form.getByLabel('SHA-1 hash, suffix hidden')).toBeVisible();
  await expect(form.getByText('This password has appeared in known breach datasets.')).toBeVisible({ timeout: 30_000 });
  await expect(form.getByText(/occurrences in the Pwned Passwords dataset/)).toBeVisible();
  await expect(form.getByText('Privacy protected: only the first 5 characters')).toBeVisible();
  await shot(page, '02-add-analysis');

  // 14. Save.
  await form.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByRole('heading', { name: 'GitHub', level: 1 })).toBeVisible();
  await expect(page.getByText('Critical').first()).toBeVisible();

  // 15–17. Lock, unlock, data persists.
  await page.getByRole('button', { name: 'Lock', exact: true }).click();
  await expect(page.getByText('Enter your PIN')).toHaveCount(0);
  await expect(page.getByText('Vault locked.')).toBeVisible();
  await page.getByLabel('PIN', { exact: true }).fill(PIN);
  await page.getByRole('button', { name: 'Unlock' }).click();
  // Unlocking returns to the page that was open; the decrypted data is back.
  await expect(page.getByRole('heading', { name: 'GitHub', level: 1 })).toBeVisible();
  await expect(page.getByText('octo-demo')).toBeVisible();
  await page.goto('/#/');
  await expect(page.getByRole('link', { name: /GitHub/ })).toBeVisible();

  // 18–19. Edit: new password → fresh analysis and fresh HIBP result.
  await page.getByRole('link', { name: /GitHub/ }).first().click();
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  const edit = page.getByRole('dialog', { name: 'Edit Password' });
  await edit.getByLabel('Password', { exact: true }).fill(STRONG_PASSWORD);
  await expect(edit.getByText('Not found in the HIBP Pwned Passwords dataset.')).toBeVisible({ timeout: 30_000 });
  await expect(edit.getByText('Very Strong', { exact: true }).first()).toBeVisible();
  await edit.getByRole('button', { name: 'Save' }).click();
  await expect(edit).toHaveCount(0);
  await expect(page.getByText('Very Strong', { exact: true }).first()).toBeVisible();

  // 20–21. Second credential with the same password → reuse detected.
  await page.goto('/#/');
  await page.getByRole('button', { name: 'Add password' }).first().click();
  const second = page.getByRole('dialog', { name: 'New Password' });
  await second.getByLabel('Title').fill('GitLab');
  await second.getByLabel('Website').fill('gitlab.com');
  await second.getByLabel('Password', { exact: true }).fill(STRONG_PASSWORD);
  await expect(second.getByText('Used by 2 accounts').first()).toBeVisible();
  await second.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByRole('heading', { name: 'GitLab', level: 1 })).toBeVisible();
  await expect(page.getByText('Used by 2 saved accounts').first()).toBeVisible();
  await expect(page.getByText('High Risk').first()).toBeVisible();

  // 22–24. Security dashboard, reuse graph, metrics and charts.
  await page.getByRole('link', { name: /Security/ }).first().click();
  await expect(page.getByRole('heading', { name: 'Security', exact: true })).toBeVisible();
  await expect(page.getByText('= 1 shared-password edges')).toBeVisible();
  await expect(page.locator('.graph-node.reused')).toHaveCount(2);
  await expect(page.locator('.stat-tile', { has: page.locator('.stat-label', { hasText: /^Reused$/ }) })).toContainText('2');
  await expect(page.locator('canvas')).toHaveCount(2);
  await expect(page.getByText('Average entropy')).toBeVisible();
  await shot(page, '03-security');

  // Search.
  await page.goto('/#/');
  await page.getByLabel('Search passwords').fill('gitl');
  await expect(page.getByText('1 result')).toBeVisible();
  await page.getByLabel('Search passwords').fill('zzz-nothing');
  await expect(page.getByText('No results')).toBeVisible();
  await page.getByLabel('Search passwords').fill('');

  // 25–26. Delete.
  await page.getByRole('link', { name: /GitLab/ }).first().click();
  await page.getByRole('button', { name: /Delete Password/ }).click();
  await page.getByRole('dialog', { name: 'Delete this password?' }).getByRole('button', { name: 'Delete' }).click();
  await expect(page.getByRole('heading', { name: 'Passwords', exact: true })).toBeVisible();
  await expect(page.getByRole('link', { name: /GitLab/ })).toHaveCount(0);

  // 27. Theme.
  await page.getByRole('link', { name: 'Settings' }).first().click();
  await page.getByRole('radio', { name: 'Dark' }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await shot(page, '04-settings-dark');

  // 30. HIBP failure handling: the check fails → "unverified", never "no match".
  await page.route('**/api/hibp/check', (route) => route.fulfill({ status: 502, contentType: 'application/json', body: JSON.stringify({ error: 'Could not reach Have I Been Pwned.', code: 'offline' }) }));
  await page.getByRole('link', { name: 'Generator' }).first().click();
  await expect(page.getByText('Breach check unavailable — breach status could not be verified.')).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText('Not found in the HIBP Pwned Passwords dataset.')).toHaveCount(0);
  await expect(page.getByText('Unverified').first()).toBeVisible();
  await page.unroute('**/api/hibp/check');
  await shot(page, '05-generator-offline');

  // 28. Auto-lock after inactivity (1 minute setting).
  await page.getByRole('link', { name: 'Settings' }).first().click();
  await page.getByLabel('Auto-Lock').selectOption('60');
  await expect(page.getByText('Settings saved')).toBeVisible();
  await page.clock.fastForward('01:05');
  await expect(page.getByText('The vault locked after a period of inactivity.')).toBeVisible();

  // 29. Wrong PIN.
  await page.getByLabel('PIN', { exact: true }).fill('000000');
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByText(/Incorrect PIN\. 4 attempts remaining/)).toBeVisible();
  await shot(page, '06-wrong-pin');

  // Unlock and load demo data (real HIBP checks for the demo set).
  await page.getByLabel('PIN', { exact: true }).fill(PIN);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await page.getByRole('link', { name: 'Settings' }).first().click();
  await page.getByRole('button', { name: /Load Demo Data/ }).click();
  await page.getByRole('dialog', { name: 'Load demo data?' }).getByRole('button', { name: 'Load Demo Data' }).click();
  await expect(page.getByText(/Demo data added/)).toBeVisible({ timeout: 60_000 });
  await page.getByRole('link', { name: /Security/ }).first().click();
  await expect(page.locator('.stat-tile', { has: page.locator('.stat-label', { hasText: /^Breached$/ }) })).toContainText(/[2-9]/);
  await expect(page.getByText('= 3 shared-password edges')).toBeVisible();
  await shot(page, '07-security-demo');

  expect(pageErrors, 'no uncaught errors in the page').toEqual([]);

  // ---- Privacy audit over every request the page made ----------------
  const origin = new URL(baseURL).origin;
  const external = requests.filter((r) => !r.url.startsWith(origin));
  expect(external, 'the page must not contact any other host').toEqual([]);

  const hibpCalls = requests.filter((r) => r.url.endsWith('/api/hibp/check'));
  expect(hibpCalls.length).toBeGreaterThan(0);
  for (const call of hibpCalls) {
    const body = JSON.parse(call.body);
    expect(Object.keys(body)).toEqual(['prefix']);
    expect(body.prefix).toMatch(/^[0-9A-F]{5}$/);
  }
  const nonVault = requests.filter((r) => r.body && !r.url.includes('/api/vault/credentials'));
  for (const r of nonVault) {
    for (const secret of [FIRST_PASSWORD, STRONG_PASSWORD, 'sunshine', 'Password123!']) {
      expect(r.body.includes(secret), `${r.url} must not carry a password`).toBe(false);
    }
  }
});

test('mobile layout renders without horizontal overflow', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/');
  await page.getByLabel('PIN', { exact: true }).fill(PIN);
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByRole('heading', { name: 'Passwords', exact: true })).toBeVisible();
  await shot(page, '08-mobile-home');
  for (const path of ['/#/', '/#/security', '/#/generator', '/#/settings', '/#/learn', '/#/list/all']) {
    await page.goto(path);
    await page.waitForTimeout(1200); // let chart animations settle before measuring/screenshotting
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow, `horizontal overflow on ${path}`).toBeLessThanOrEqual(0);
    await shot(page, `10-mobile-${path.replace(/\W+/g, '-')}`, true);
  }
  await page.goto('/#/list/all');
  await page.getByRole('link', { name: /Demo · Breached/ }).click();
  await expect(page.getByText('This password has appeared in known breach datasets.')).toBeVisible();
  await shot(page, '09-mobile-detail');
});

test('favorites, categories, copy, reports, export/import, change PIN and clear vault', async ({ page }) => {
  const pageErrors = [];
  page.on('pageerror', (err) => pageErrors.push(err.message));
  await page.goto('/');
  await page.getByLabel('PIN', { exact: true }).fill(PIN);
  await page.getByRole('button', { name: 'Unlock' }).click();

  // Categories.
  await page.goto('/#/list/wifi');
  await expect(page.getByRole('link', { name: /Demo · Home Wi-Fi/ })).toBeVisible();
  await expect(page.locator('.credential-row')).toHaveCount(1);
  await page.goto('/#/list/passkeys');
  await expect(page.getByText('Passkeys are not supported')).toBeVisible();

  // Favorites.
  await page.goto('/#/list/all');
  await page.getByRole('link', { name: /Demo · Weak example/ }).click();
  await page.getByRole('button', { name: 'Add to favorites' }).click();
  await expect(page.getByRole('button', { name: 'Remove from favorites' })).toBeVisible();
  await page.goto('/#/list/favorites');
  await expect(page.getByRole('link', { name: /Demo · Weak example/ })).toBeVisible();

  // Detail: reveal, copy, notes, open website.
  await page.getByRole('link', { name: /Demo · Weak example/ }).click();
  await page.getByRole('button', { name: 'Show password' }).click();
  await expect(page.locator('.row-title.mono')).toHaveText('sunshine');
  await page.getByRole('button', { name: 'Copy password' }).first().click();
  await expect(page.getByText(/Password copied — clipboard clears in 30s/)).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('sunshine');
  await page.getByRole('button', { name: 'Copy username' }).first().click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('demo.weak');
  await expect(page.getByText('Demo data for presentations — not a real account.')).toBeVisible();
  // Demo domains do not resolve; answer them locally so the opened URL can be checked.
  await page.context().route('https://weak.example.com/**', (route) => route.fulfill({ status: 200, contentType: 'text/html', body: 'ok' }));
  const [popup] = await Promise.all([page.waitForEvent('popup'), page.getByRole('button', { name: 'Open website' }).first().click()]);
  await popup.waitForLoadState();
  expect(popup.url()).toBe('https://weak.example.com/');
  await popup.close();

  // Per-credential security report never contains the password.
  const [report] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: /Export Security Report/ }).click()]);
  const reportText = await (await report.createReadStream()).toArray().then((c) => Buffer.concat(c).toString('utf8'));
  expect(reportText).toContain('Password Security Report');
  expect(reportText).toContain('Keyspace');
  expect(reportText).not.toContain('sunshine');

  // Encrypted export → import.
  await page.goto('/#/list/all');
  const before = await page.locator('.credential-row').count();
  await page.goto('/#/settings');
  const [exported] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: /Export Encrypted Vault/ }).click()]);
  const exportPath = await exported.path();
  const exportText = await (await exported.createReadStream()).toArray().then((c) => Buffer.concat(c).toString('utf8'));
  expect(JSON.parse(exportText).format).toBe('secure-password-vault-export');
  for (const secret of ['sunshine', 'Password123!', STRONG_PASSWORD, PIN]) expect(exportText).not.toContain(secret);
  await page.locator('input[type="file"]').setInputFiles(exportPath);
  const importSheet = page.getByRole('dialog', { name: 'Import Encrypted Vault' });
  await importSheet.getByLabel('Export file PIN').fill('111111');
  await importSheet.getByRole('button', { name: 'Import' }).click();
  await expect(importSheet.getByText('Incorrect PIN for this export file.')).toBeVisible();
  await importSheet.getByLabel('Export file PIN').fill(PIN);
  await importSheet.getByRole('button', { name: 'Import' }).click();
  await expect(page.getByText(`Imported ${before} items`)).toBeVisible();
  await page.goto('/#/list/all');
  await expect(page.locator('.credential-row')).toHaveCount(before * 2);

  // Change PIN, then unlock with the new one.
  await page.goto('/#/settings');
  await page.getByRole('button', { name: 'Change PIN' }).click();
  const sheet = page.getByRole('dialog', { name: 'Change PIN' });
  await sheet.getByLabel('Enter your current PIN').fill(PIN);
  await sheet.getByRole('button', { name: 'Continue' }).click();
  await sheet.getByLabel('Enter a new PIN (4–12 digits)').fill('135790');
  await sheet.getByRole('button', { name: 'Continue' }).click();
  await sheet.getByLabel('Confirm the new PIN').fill('135790');
  await sheet.getByRole('button', { name: 'Change PIN' }).click();
  await expect(page.getByText('PIN changed')).toBeVisible();
  await page.getByRole('button', { name: 'Lock', exact: true }).click();
  await page.getByLabel('PIN', { exact: true }).fill('135790');
  await page.getByRole('button', { name: 'Unlock' }).click();
  await expect(page.getByRole('heading', { name: 'Settings', exact: true })).toBeVisible();

  // Clear vault → back to onboarding.
  await page.getByRole('button', { name: 'Clear Vault' }).click();
  const clear = page.getByRole('dialog', { name: 'Clear Vault' });
  await clear.getByLabel('PIN', { exact: true }).fill('135790');
  await clear.getByRole('button', { name: 'Permanently Clear Vault' }).click();
  await expect(page.getByRole('heading', { name: 'Welcome to Secure Password Vault' })).toBeVisible();
  expect(pageErrors).toEqual([]);
});
