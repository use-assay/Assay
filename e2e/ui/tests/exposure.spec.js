// The account exposure view (#610) as a reader sees it: one row per held
// asset, paged to the end, undetermined and failed rows distinct from clear
// ones, no aggregate, a visible wait on 429, and ?account= deep links.
//
// Tests in this file run in order on one worker; the rate-limit test drains
// the server's per-client exposure bucket, so it is last.
const { test, expect } = require('@playwright/test');
const S = require('./subjects');
const { expectAccessible } = require('./a11y');

test.beforeEach(async ({ page }) => {
  page.on('pageerror', err => { throw new Error('uncaught page error: ' + err.message); });
});

function rows(page) {
  return page.getByRole('list', { name: 'Assets held by ' + S.ACCOUNT }).getByRole('listitem');
}

function row(page, asset) {
  return rows(page).filter({ has: page.getByRole('link', { name: 'Open ' + asset + ' for this account' }) });
}

test('deep link ?account= restores the view and pages to the last page, then stops', async ({ page }) => {
  await page.goto('/?account=' + S.ACCOUNT);

  await expect(page.getByRole('tab', { name: 'Account exposure' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByLabel('Account (G… or M… address)')).toHaveValue(S.ACCOUNT);

  // First page: ten of eleven, and the page says the list is partial.
  await expect(rows(page)).toHaveCount(10);
  await expect(page.getByText('holds ' + S.HELD + ' credit trustlines. Showing 10 of ' + S.HELD)).toBeVisible();
  await expect(page.getByText('This list is partial: assets not yet loaded have not been checked.')).toBeVisible();

  await page.getByRole('button', { name: 'Load more' }).click();

  // Last page: everything is shown, the partial warning is gone, and there is
  // nothing more to load.
  await expect(rows(page)).toHaveCount(S.HELD);
  await expect(page.getByText('Showing ' + S.HELD + ' of ' + S.HELD)).toBeVisible();
  await expect(page.getByText('End of list: every trustline this account holds has been shown.')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Load more' })).toHaveCount(0);
  await expect(page.getByText('This list is partial')).toHaveCount(0);
  await expectAccessible(page, 'exposure, last page');
});

test('complete, undetermined and failed assets are visibly distinct', async ({ page }) => {
  await page.goto('/?account=' + S.ACCOUNT);
  await expect(rows(page)).toHaveCount(10);
  await page.getByRole('button', { name: 'Load more' }).click();
  await expect(rows(page)).toHaveCount(S.HELD);

  const clear = row(page, S.CLEAR);
  await expect(clear).toContainText('Complete');
  await expect(clear).toContainText('Issuer capability: clear');
  await expect(clear).toContainText('Your trustline:');
  await expect(clear).not.toContainText('floor');

  const undetermined = row(page, S.UNDETERMINED);
  await expect(undetermined).toContainText('Undetermined — the severity shown is a floor');
  await expect(undetermined).toContainText('reputation (StellarExpert curated listings and blocked domains)');
  await expect(undetermined).not.toContainText('Complete');

  const failed = row(page, S.FAILED);
  await expect(failed).toContainText('Scan failed — no answer for this asset');
  await expect(failed).toContainText('Reason:');
  await expect(failed).toContainText('do not read it as safe');
  await expect(failed).not.toContainText('Your trustline:');

  const high = row(page, S.HIGH);
  await expect(high).toContainText('Issuer capability: high');
});

test('no aggregate or portfolio score is rendered', async ({ page }) => {
  await page.goto('/?account=' + S.ACCOUNT);
  await expect(rows(page)).toHaveCount(10);
  await page.getByRole('button', { name: 'Load more' }).click();
  await expect(rows(page)).toHaveCount(S.HELD);

  // The one permitted mention of a score is the sentence saying there is none.
  const text = (await page.getByRole('tabpanel', { name: 'Account exposure' }).innerText())
    .replace('they are not combined into a score', '')
    .replace('There is no overall score.', '');
  for (const forbidden of [
    /\bscore\b/i,
    /portfolio/i,
    /overall/i,
    // A standalone count before a verdict word ("3 clear"), not an issuer key
    // that happens to end in digits followed by a row's severity badge.
    /(^|[^A-Z0-9])\d+\s+(safe|clear|risky|dangerous)\b/i,
    /\d+\s*%/,
    /\b(safe|clear|risky)\s*:\s*\d+/i,
  ]) {
    expect(text, 'exposure view renders an aggregate matching ' + forbidden).not.toMatch(forbidden);
  }
});

test('a row links to the single-asset view for that asset and account', async ({ page }) => {
  await page.goto('/?account=' + S.ACCOUNT);
  await page.getByRole('link', { name: 'Open ' + S.HIGH + ' for this account' }).click();

  await expect(page).toHaveURL(new RegExp('[?&]asset=' + S.HIGH));
  await expect(page).toHaveURL(new RegExp('[?&]holder=' + S.ACCOUNT));
  await expect(page.getByRole('heading', { name: 'Holder trustline' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Observation history' })).toBeVisible();
});

test('usable at 320px: no horizontal scrolling', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 900 });
  await page.goto('/?account=' + S.ACCOUNT);
  await expect(rows(page)).toHaveCount(10);
  const overflow = await page.evaluate(() =>
    document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow, 'page scrolls horizontally at 320px').toBeLessThanOrEqual(0);
  await expectAccessible(page, 'exposure at 320px');
});

test('a mistyped account is refused before any request', async ({ page }) => {
  await page.goto('/');
  await page.getByRole('tab', { name: 'Account exposure' }).click();
  await page.getByLabel('Account (G… or M… address)').fill('GNOTANACCOUNT');
  await page.getByRole('button', { name: 'Check exposure' }).click();
  await expect(page.getByText('Must be a G… address (56 characters)')).toBeVisible();
  await expect(page.getByRole('list', { name: 'Assets held by GNOTANACCOUNT' })).toHaveCount(0);
});

test('429: the wait is shown with a countdown, and the page loads after it', async ({ page }) => {
  await page.goto('/');
  await page.getByRole('tab', { name: 'Account exposure' }).click();
  await page.getByLabel('Account (G… or M… address)').fill(S.ACCOUNT);

  // Drain this client's exposure bucket with direct requests until the server
  // refuses one, then ask the page for the same thing immediately.
  let refused = false;
  for (let i = 0; i < 30 && !refused; i++) {
    const r = await page.request.get('/api/v1/exposure?account=' + S.ACCOUNT);
    refused = r.status() === 429;
  }
  expect(refused, 'the server never rate-limited exposure').toBe(true);

  const times = [];
  page.on('response', r => {
    if (r.url().includes('/api/v1/exposure')) times.push({ status: r.status(), at: Date.now() });
  });
  await page.getByRole('button', { name: 'Check exposure' }).click();

  const wait = page.getByRole('status').filter({ hasText: 'Rate limited.' });
  await expect(wait).toBeVisible();
  await expect(wait).toContainText(/The server asked to wait \d+ seconds?/);
  await expect(wait).toContainText(/Loading this page again/);

  // The page then loads by itself, after the wait and not before it.
  await expect(rows(page).first()).toBeVisible({ timeout: 30_000 });
  const first429 = times.find(t => t.status === 429);
  const firstOK = times.find(t => t.status === 200);
  expect(first429, 'the page never saw the 429').toBeTruthy();
  expect(firstOK.at - first429.at, 'retried before the Retry-After wait').toBeGreaterThanOrEqual(900);
  await expect(page.getByRole('status').filter({ hasText: 'Rate limited.' })).toHaveCount(0);
});
