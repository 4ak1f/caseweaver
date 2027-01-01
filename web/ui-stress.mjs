// Opens every case on a running server and reports errors, slow cases and pages wider than the screen:
// URL=http://127.0.0.1:8000 SHOTS=out CHROME=/path/to/chrome node ui-stress.mjs
import { chromium } from "playwright";
const url = process.env.URL, shots = process.env.SHOTS;
const browser = await chromium.launch({ executablePath: process.env.CHROME });
const page = await browser.newPage({ viewport: { width: 1360, height: 900 } });
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
page.on("dialog", async (d) => { errors.push("dialog " + d.message()); await d.dismiss(); });
await page.goto(url);
await page.locator(".spools button").first().waitFor();
const count = await page.locator(".spools button").count();
let slow = 0, wide = [];
for (let i = 0; i < count; i++) {
  const t = Date.now();
  await page.locator(".spools button").nth(i).click();
  await page.locator("h2").first().waitFor();
  await page.waitForTimeout(100);
  slow = Math.max(slow, Date.now() - t);
  const over = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  if (over > 1) wide.push([i, over]);
  if (i === 0 || i === count - 1) { await page.waitForTimeout(1200); await page.screenshot({ path: `${shots}/ui-${i}.png` }); }
}
for (const width of [390]) {
  await page.setViewportSize({ width, height: 800 });
  for (let i = 0; i < count; i += 5) {
    await page.locator(".spools button").nth(i).click();
    await page.waitForTimeout(300);
    const over = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    if (over > 1) wide.push([`${i}@${width}`, over]);
  }
  await page.screenshot({ path: `${shots}/ui-narrow.png` });
}
console.log({ count, slowest_ms: slow, wider_than_screen: wide, errors });
await browser.close();
