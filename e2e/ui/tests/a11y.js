// axe-core check shared by every state. WCAG 2.x A and AA rules only: the
// level the page's own focus and contrast notes commit to.
const AxeBuilder = require('@axe-core/playwright').default;
const { expect } = require('@playwright/test');

async function expectAccessible(page, label) {
  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze();
  const summary = results.violations.map(v =>
    `${v.id} (${v.impact}): ${v.help} — ${v.nodes.map(n => n.target.join(' ')).join(', ')}`);
  expect(summary, `axe violations on ${label}`).toEqual([]);
}

module.exports = { expectAccessible };
