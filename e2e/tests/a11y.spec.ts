import AxeBuilder from '@axe-core/playwright'
import { expect, test } from '@playwright/test'

for (const [name, hash, ready] of [
  ['sign-in', '#/login', 'sdk-auth-login'],
  ['sign-up', '#/register', 'sdk-auth-register'],
] as const) {
  test(`axe finds no serious or critical violation on the ${name} screen`, async ({ page }) => {
    await page.goto(`/${hash}`)
    await expect(page.locator(ready).locator('input').first()).toBeVisible()
    const { violations, passes } = await new AxeBuilder({ page }).analyze()
    // A scan that checked nothing would pass vacuously.
    expect(passes.length).toBeGreaterThan(10)
    // Lesser findings are reported, not enforced.
    for (const v of violations.filter((x) => x.impact !== 'serious' && x.impact !== 'critical')) {
      test.info().annotations.push({ type: `axe-${v.impact}`, description: `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join('; ')}` })
    }
    const blocking = violations.filter((v) => v.impact === 'serious' || v.impact === 'critical')
    expect(
      blocking.map((v) => ({ rule: v.id, impact: v.impact, nodes: v.nodes.map((n) => n.target.join(' ')) })),
    ).toEqual([])
  })
}
