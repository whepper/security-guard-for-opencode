/**
 * Fuzz/ReDoS resilience tests for the embedded-path regex and command
 * analyzer. Feeds pathological inputs and asserts the engine completes
 * within a reasonable time bound (no catastrophic backtracking).
 */
import { test } from "node:test"
import assert from "node:assert/strict"
import { analyzeCommand, GENERATED_GUARD_POLICY } from "../../plugin/security-guard.js"

const P = GENERATED_GUARD_POLICY
const TIME_BUDGET_MS = 500

function timed(fn) {
  const start = performance.now()
  const result = fn()
  const elapsed = performance.now() - start
  return { result, elapsed }
}

test("fuzz: EMBEDDED_PATH_RE does not backtrack catastrophically on long non-matching input", () => {
  const pathological = "a".repeat(100000) + ".env"
  const { elapsed } = timed(() => analyzeCommand(P, `cat ${pathological}`))
  assert.ok(elapsed < TIME_BUDGET_MS, `took ${elapsed.toFixed(1)}ms (budget ${TIME_BUDGET_MS}ms)`)
})

test("fuzz: many nested alternation triggers", () => {
  const payload = "(.env|.pem|.key|id_rsa|authorized_keys)".repeat(500)
  const { elapsed } = timed(() => analyzeCommand(P, `echo ${payload}`))
  assert.ok(elapsed < TIME_BUDGET_MS, `took ${elapsed.toFixed(1)}ms`)
})

test("fuzz: deeply nested command substitution", () => {
  let cmd = "echo hello"
  for (let i = 0; i < 50; i++) cmd = `echo $(${cmd})`
  const { elapsed } = timed(() => analyzeCommand(P, cmd))
  assert.ok(elapsed < TIME_BUDGET_MS, `took ${elapsed.toFixed(1)}ms`)
})

test("fuzz: long token stream with mixed path-like fragments", () => {
  const tokens = Array.from({ length: 1000 }, (_, i) => `file${i}.env`).join(" ")
  const { elapsed } = timed(() => analyzeCommand(P, `cat ${tokens}`))
  assert.ok(elapsed < TIME_BUDGET_MS, `took ${elapsed.toFixed(1)}ms`)
})

test("fuzz: pathological glob pattern does not hang glob matcher", () => {
  const glob = "*".repeat(1000) + ".env"
  const { elapsed } = timed(() => analyzeCommand(P, `cat ${glob}`))
  assert.ok(elapsed < TIME_BUDGET_MS, `took ${elapsed.toFixed(1)}ms`)
})

test("fuzz: long variable expansion chain", () => {
  let cmd = "cat .env"
  for (let i = 0; i < 20; i++) cmd = `A${i}=x; ${cmd}`
  const { elapsed } = timed(() => analyzeCommand(P, cmd))
  assert.ok(elapsed < TIME_BUDGET_MS, `took ${elapsed.toFixed(1)}ms`)
})
