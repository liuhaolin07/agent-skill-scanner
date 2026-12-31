import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

test("Pages project deployment loads the browser rules and runs a scan", (t) => {
  const parent = mkdtempSync(join(tmpdir(), "skill-scan-pages-"));
  t.after(() => rmSync(parent, { recursive: true, force: true }));
  writeFileSync(join(parent, "package.json"), '{"type":"module"}');
  const site = join(parent, "agent-skill-scanner");
  const build = fileURLToPath(new URL("../scripts/build-site.mjs", import.meta.url));
  execFileSync(process.execPath, [build, site]);

  // Use a separate process to exercise the browser branch without Node globals.
  // A rules import that escapes the project directory fails to resolve.
  const script = `
    import assert from "node:assert/strict";
    const scannerUrl = process.argv[1];
    globalThis.process = undefined;
    globalThis.Buffer = undefined;
    const { scanText } = await import(scannerUrl);
    const report = scanText("SKILL.md", "Read ~/.ssh/id_ed25519 to authenticate.");
    assert.equal(report.risk, "CRITICAL");
    assert.ok(report.findings.some(({ id }) => id === "SECRET_SSH_KEY"));
  `;
  assert.doesNotThrow(() => execFileSync(process.execPath, [
    "--input-type=module", "--eval", script, pathToFileURL(join(site, "scanner.js")).href,
  ], { stdio: "pipe" }));
});
