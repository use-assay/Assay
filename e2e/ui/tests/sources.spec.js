// Sources panel (#768): the report's sources block lists every source with its
// state and reason, marks failed sources distinctly, and handles a report with
// no sources. The panel starts collapsed, so the tests open it the way a
// reader does.
const { test, expect } = require('@playwright/test');
const S = require('./subjects');
const { expectAccessible } = require('./a11y');

async function scan(page, asset) {
  await page.goto('/');
  await page.getByLabel('Asset (CODE-ISSUER)').fill(asset);
  await page.getByRole('button', { name: 'Scan', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'Observation history' })).toBeVisible();
}

async function openSources(page) {
  const panel = page.locator('details.sources-panel');
  await expect(panel).toBeVisible();
  if (!(await panel.evaluate(node => node.open))) {
    await panel.locator('summary').click();
  }
  await expect(panel).toHaveAttribute('open', '');
  return panel;
}

test.beforeEach(async ({ page }) => {
  page.on('pageerror', err => { throw new Error('uncaught page error: ' + err.message); });
});

test('sources: each source shows state and reason, and failed sources stand out', async ({ page }) => {
  await scan(page, S.CLEAR);
  const panel = await openSources(page);

  const rows = panel.locator('li.source-row');
  expect(await rows.count()).toBeGreaterThan(0);
  for (const row of await rows.all()) {
    await expect(row.locator('.source-name')).toHaveText(/\S/);
    await expect(row.locator('.source-state')).toHaveText(/\S/);
    await expect(row.locator('.source-reason')).toContainText('Reason:');
  }

  await expect(panel.locator('li.source-row[data-state="answered"]').first()).toContainText('Answered');
  await expect(panel.locator('li.source-row[data-state="skipped"]').first()).toContainText('Skipped');

  const failed = panel.locator('li.source-row[data-state="failed"]').first();
  await expect(failed).toBeVisible();
  await expect(failed).toContainText('Failed');
  await expect(failed).toContainText('Reason:');
  await expect(failed).toHaveClass(/source-failed/);
  await expectAccessible(page, 'sources');
});

test('sources: a report with no sources still shows the panel and empty state', async ({ page }) => {
  await page.route('**/api/v1/scan?*', async route => {
    const response = await route.fetch();
    const body = await response.json();
    delete body.sources;
    await route.fulfill({ response, json: body });
  });

  await scan(page, S.CLEAR);
  const panel = await openSources(page);
  await expect(panel).toContainText('This report lists no data sources.');
  await expect(panel.locator('li.source-row')).toHaveCount(0);
  await expectAccessible(page, 'sources-empty');
});
