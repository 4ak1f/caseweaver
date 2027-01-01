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
await page.mouse.move(700, 430);
await shot("start");
await page.getByRole("button", { name: "Load a sample intrusion" }).click();
await page.getByRole("heading", { level: 2 }).waitFor();
await page.getByRole("button", { name: /^rundll32\.exe:/ }).first().waitFor();
await page.waitForTimeout(1800);
await shot("case");

// The shuttle hides what has not happened yet; replay runs it forward again.
const position = page.getByLabel("Replay position");
const clock = page.locator("output");
const end = await clock.innerText();
await position.fill("0");
assert.notEqual(await clock.innerText(), end);
await page.getByRole("button", { name: "Replay the attack" }).click();
await page.waitForTimeout(5000);
assert.ok(Number(await position.inputValue()) > 100, "replay advances");
await shot("replay");
await page.getByRole("button", { name: "Pause" }).click();
await position.fill(await position.getAttribute("max"));

await page.getByRole("button", { name: /^rundll32\.exe:/ }).first().click();
await page.getByRole("button", { name: /^Mute this rule for/ }).waitFor();
await shot("finding");
const before = await page.locator(".tape li").count();
await page.getByRole("button", { name: "Mute this rule everywhere" }).click();
await page.getByText("1 muted rule").waitFor();
await page.waitForTimeout(800);
assert.ok((await page.locator(".tape li").count()) < before);
await page.getByText("1 muted rule").click();
await page.getByRole("button", { name: /^Unmute/ }).click();
await page.getByText("1 muted rule").waitFor({ state: "detached" });

await page.getByLabel("Note").fill("Macro dropped a loader");
await page.getByRole("radio", { name: /True positive/ }).click();
await page.getByRole("radio", { name: /True positive/, checked: true }).waitFor();
await page.locator(".history").getByText("Macro dropped a loader").waitFor();
const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", { name: "Download the report" }).click()]);
assert.match(download.suggestedFilename(), /\.md$/);

await page.getByRole("button", { name: /theme$/ }).click();
await shot("light", { fullPage: true });
await page.setViewportSize({ width: 390, height: 844 });
await shot("mobile", { fullPage: true });
assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= 390), "page scrolls sideways");
assert.deepEqual(errors, []);
await browser.close();
console.log("e2e ok");
