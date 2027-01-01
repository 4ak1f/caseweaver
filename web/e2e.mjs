// Drives the built app in a real browser. Start the server first: python -m caseweaver serve --db e2e.db
import assert from "node:assert/strict";
import { chromium } from "playwright";

const url = process.env.URL ?? "http://127.0.0.1:8000";
const shots = process.env.SHOTS;
const browser = await chromium.launch({ executablePath: process.env.CHROME || undefined });
const page = await browser.newPage({ viewport: { width: 1360, height: 900 }, colorScheme: "dark" });
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
const shot = async (name, options) => { if (shots) { await page.waitForTimeout(1500); await page.screenshot({ path: `${shots}/${name}.png`, ...options }); } };

await page.goto(url);
await page.getByRole("button", { name: "Load a sample intrusion" }).waitFor();
await page.mouse.move(1000, 300);
await shot("start");
await page.getByRole("button", { name: "Load a sample intrusion" }).click();
await page.getByRole("heading", { level: 2 }).waitFor();
await page.getByRole("button", { name: /^rundll32\.exe, \d+ findings/ }).waitFor();
await shot("case");

// Replay from the start: fewer processes, then all of them again.
const nodes = page.locator(".graph .node");
const all = await nodes.count();
await page.getByLabel("Replay position").fill("0");
await page.waitForTimeout(600);
assert.ok((await nodes.count()) < all, "replay hides later processes");
await page.getByRole("button", { name: "Replay the attack" }).click();
await page.waitForTimeout(2500);
await shot("replay");
const slider = page.getByLabel("Replay position");
await slider.fill(await slider.getAttribute("max"));

await page.getByRole("button", { name: /^rundll32\.exe/ }).click();
await page.getByRole("button", { name: "Show all processes" }).waitFor();
await page.locator(".timeline .row").first().click();
await page.getByRole("button", { name: /^Mute this rule for/ }).waitFor();
await shot("finding", { fullPage: true });
const before = await page.locator(".timeline .row").count();
await page.getByRole("button", { name: "Mute this rule everywhere" }).click();
await page.getByText("1 muted rule").waitFor();
await page.waitForTimeout(800);
assert.ok((await page.locator(".timeline .row").count()) < before);
await page.getByText("1 muted rule").click();
await page.getByRole("button", { name: /^Unmute/ }).click();
await page.getByText("1 muted rule").waitFor({ state: "detached" });

await page.getByLabel("Note").fill("Macro dropped a loader");
await page.getByRole("button", { name: "True positive" }).click();
await page.locator(".stamp.true_positive").waitFor();
await page.getByText("Macro dropped a loader").waitFor();
const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "Report" }).click()]);
assert.match(download.suggestedFilename(), /\.md$/);

await page.emulateMedia({ colorScheme: "light" });
await shot("light");
await page.setViewportSize({ width: 390, height: 844 });
await shot("mobile", { fullPage: true });
assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= 390), "page scrolls sideways");
assert.deepEqual(errors, []);
await browser.close();
console.log("e2e ok");
