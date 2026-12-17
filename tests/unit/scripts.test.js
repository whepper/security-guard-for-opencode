/**
 * Tests for the scripts/ tooling: generate-config, validate, scan-secrets,
 * and security-test (offline mode). install/uninstall/doctor require a live
 * OpenCode installation and are covered by docs/installation.md manual checks.
 */
import { test } from "node:test"
import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { fileURLToPath } from "node:url"
import path from "node:path"

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..")

function run(script, args = []) {
  return execFileSync(process.execPath, [path.join(ROOT, "scripts", script), ...args], {
    cwd: ROOT,
    encoding: "utf8",
    stdio: "pipe",
  })
}

test("generate-config --check passes (no drift)", () => {
  const out = run("generate-config.mjs", ["--check"])
  assert.match(out, /no drift/)
})

test("generate-config --profile strict --check may drift but does not crash", () => {
  // Strict profile generates different output; --check against baseline files
  // should report drift but exit cleanly (not throw).
  try {
    run("generate-config.mjs", ["--profile", "strict", "--check"])
  } catch (e) {
    assert.match(String(e.message), /DRIFT|exit code/i)
  }
})

test("validate.mjs exits 0 and reports all checks ok", () => {
  const out = run("validate.mjs")
  assert.match(out, /required files exist/)
  assert.match(out, /policy\/policy\.jsonc parses/)
  assert.match(out, /plugin files pass Node syntax check/)
  assert.doesNotMatch(out, /FAIL/)
})

test("scan-secrets.mjs exits 0 (clean repo)", () => {
  const out = run("scan-secrets.mjs")
  assert.match(out, /scan clean/)
})

test("security-test.mjs runs offline against repo plugin and reports engine checks", async () => {
  const pluginPath = path.join(ROOT, "plugin", "security-guard.js")
  const out = run("security-test.mjs", ["--plugin", pluginPath, "--json"])
  const report = JSON.parse(out)
  assert.ok(Array.isArray(report.results), "results array present")
  const engineChecks = report.results.filter((r) => r.name.startsWith("engine:"))
  assert.ok(engineChecks.length >= 10, `expected >=10 engine checks, got ${engineChecks.length}`)
  const failures = report.results.filter((r) => r.status === "FAIL")
  assert.equal(failures.length, 0, `no FAIL results: ${JSON.stringify(failures)}`)
})
