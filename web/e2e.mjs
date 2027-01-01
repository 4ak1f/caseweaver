// Drives the built app in a real browser. Start the server first: python -m caseweaver serve --db e2e.db
import AxeBuilder from "@axe-core/playwright";
import assert from "node:assert/strict";
import { chromium } from "playwright";

const url = process.env.URL ?? "http://127.0.0.1:8000";
const shots = process.env.SHOTS;
const browser = await chromium.launch({ executablePath: process.env.CHROME || undefined });
const context = await browser.newContext({ viewport: { width: 1360, height: 900 }, colorScheme: "dark" });
const page = await context.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
const shot = async (name, options) => { if (shots) { await page.waitForTimeout(1500); await page.screenshot({ path: `${shots}/${name}.png`, ...options }); } };

await page.goto(url);
await page.getByRole("button", { name: "Load a sample intrusion" }).waitFor();
await page.mouse.move(700, 430);
await shot("start");
const audit = async (where) => {
  await page.waitForTimeout(700);
  const { violations } = await new AxeBuilder({ page }).analyze();
  for (const v of violations) console.log(`axe ${where}: ${v.id} (${v.impact}) x${v.nodes.length} ${v.nodes[0].target} ${v.nodes[0].failureSummary?.split("\n")[1] ?? ""}`);
  findings += violations.length;
};
let findings = 0;
await audit("start");
await page.getByRole("button", { name: "Load a sample intrusion" }).click();
await page.getByRole("heading", { level: 2 }).waitFor();
await page.getByRole("button", { name: /^rundll32\.exe:/ }).first().waitFor();
await page.waitForTimeout(1800);
await shot("case");
await audit("case");
// The needle follows the pointer, and gets out of the way over text fields.
await page.mouse.move(600, 500);
assert.equal(await page.locator(".needle.away").count(), 0);
await page.getByLabel("Note").hover();
assert.equal(await page.locator(".needle.away").count(), 1);
await page.getByRole("button", { name: "Replay the attack" }).hover();
await page.waitForTimeout(600);
await shot("needle");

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
await audit("finding");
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
await audit("light");
// A file that is not a log says so, and the message can be dismissed.
await page.locator("input[type=file]").setInputFiles({ name: "notes.json", mimeType: "application/json", buffer: Buffer.from("not a log") });
await page.getByRole("alert").waitFor();
await page.getByRole("button", { name: "Dismiss" }).click();
assert.equal(await page.getByRole("alert").count(), 0);
console.log(`accessibility findings: ${findings}`);
await page.setViewportSize({ width: 390, height: 844 });
await shot("mobile", { fullPage: true });
assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= 390), "page scrolls sideways");
assert.deepEqual(errors.filter((m) => !m.includes("422")), []);
await browser.close();
console.log("e2e ok");
