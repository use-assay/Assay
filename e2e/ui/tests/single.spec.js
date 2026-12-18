// What a reader sees for one asset, in every state #612 names. Each test
// drives the page the way a person does (type, press Scan) and asserts the
// visible wording and roles, never CSS.
const { test, expect } = require('@playwright/test');
const S = require('./subjects');
const { expectAccessible } = require('./a11y');

async function scan(page, asset) {
  await page.goto('/');
  await page.getByLabel('Asset (CODE-ISSUER)').fill(asset);
  await page.getByRole('button', { name: 'Scan', exact: true }).click();
}

// A finished render ends with the history section; waiting for it means the
// attestation and history fetches have both come back.
async function rendered(page) {
  await expect(page.getByRole('heading', { name: 'Observation history' })).toBeVisible();
}

function severityCard(page) {
  return page.getByRole('heading', { name: 'Severity — issuer capability' }).locator('..');
}

// Every render path must run without a script error; a throw that leaves a
// half-built page is the failure the static ui_test.go cannot see.
test.beforeEach(async ({ page }) => {
  page.on('pageerror', err => { throw new Error('uncaught page error: ' + err.message); });
});

test('clear: no issuer power, complete, attestable', async ({ page }) => {
  await scan(page, S.CLEAR);
  await rendered(page);

  const card = severityCard(page);
  await expect(card).toContainText('clear');
  await expect(card).toContainText('The issuer holds no authorization flags.');
  await expect(card).not.toContainText('This level is a floor.');
  await expect(page.getByText('Undetermined — this is not a clean result')).toHaveCount(0);

  await expect(page.getByRole('heading', { name: 'Accountability — who stands behind it' }).locator('..'))
    .toContainText('verified');
  await expect(page.getByRole('heading', { name: 'Attestation arguments' }).locator('..'))
    .toContainText('evidence_hash');
  await expect(page).toHaveURL(new RegExp('[?&]asset=' + S.CLEAR));
  await expectAccessible(page, 'clear');
});

test('high: the issuer can confiscate a balance', async ({ page }) => {
  await scan(page, S.HIGH);
  await rendered(page);

  const card = severityCard(page);
  await expect(card).toContainText('high');
  await expect(card).toContainText('The issuer can confiscate an existing balance.');
  await expect(page.getByText('Undetermined — this is not a clean result')).toHaveCount(0);
  await expectAccessible(page, 'high');
});

test('critical by reputation: escalated from a clear capability', async ({ page }) => {
  await scan(page, S.CRITICAL);
  await rendered(page);

  const card = severityCard(page);
  await expect(card).toContainText('critical');
  await expect(card).toContainText('Escalated by a curated malicious listing.');
  // Reputation can raise a level, never lower one: the page must say the
  // capability underneath is clear and the level came from reputation.
  await expect(card).toContainText('Escalated from clear by curated reputation evidence.');
  await expectAccessible(page, 'critical');
});

test('undetermined: named check, severity shown as a floor, not attestable', async ({ page }) => {
  await scan(page, S.UNDETERMINED);
  await rendered(page);

  await expect(page.getByText('Undetermined — this is not a clean result')).toBeVisible();
  await expect(page.getByText('Could not complete:')).toBeVisible();
  await expect(page.getByRole('listitem').filter({
    hasText: 'reputation (StellarExpert curated listings and blocked domains)',
  })).toBeVisible();
  await expect(page.getByText('The severity shown is a floor, not an answer')).toBeVisible();

  const card = severityCard(page);
  await expect(card).toContainText('medium');
  await expect(card).toContainText('This level is a floor.');

  await expect(page.getByText('Not attestable.')).toBeVisible();
  await expectAccessible(page, 'undetermined');
});

test('not found: an error, never a safety result', async ({ page }) => {
  await scan(page, S.NOT_FOUND);

  await expect(page.getByText('Could not scan.')).toBeVisible();
  await expect(page.getByText('asset not found on the ledger')).toBeVisible();
  await expect(page.getByText('This is not a safety result.')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Severity — issuer capability' })).toHaveCount(0);
  await expectAccessible(page, 'not found');
});

test('history: two scans of one asset show two observations and the change between them', async ({ page }) => {
  await scan(page, S.HIGH);
  await rendered(page);
  await page.getByRole('button', { name: 'Scan', exact: true }).click();
  await rendered(page);

  const history = page.getByRole('heading', { name: 'Observation history' }).locator('..');
  await expect(history.getByText('Completeness: complete').first()).toBeVisible();
  expect(await history.getByText('Completeness: complete').count()).toBeGreaterThanOrEqual(2);
  await expect(history.getByText('no capability change').first()).toBeVisible();
  await expect(history).not.toContainText('No observations recorded for this asset.');
  await expectAccessible(page, 'history');
});

test('holder deep link: ?asset=&holder= restores the scan with the trustline card', async ({ page }) => {
  await page.goto('/?asset=' + S.HIGH + '&holder=' + S.ACCOUNT);
  await rendered(page);

  await expect(page.getByLabel('Asset (CODE-ISSUER)')).toHaveValue(S.HIGH);
  const trust = page.getByRole('heading', { name: 'Holder trustline' }).locator('..');
  await expect(trust).toContainText('Account: ' + S.ACCOUNT);
  await expect(trust).toContainText('Holder trustline flags');
  await expectAccessible(page, 'holder');
});
