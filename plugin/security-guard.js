/**
 * Security Guard for OpenCode — OpenCode V2 adapter (Layer 4 entrypoint).
 *
 * Platform: OpenCode V2 (opencode2). Verified against 0.0.0-beta-18219:
 *   - plugins are ESM modules whose DEFAULT EXPORT is an OBJECT
 *     ({ id, async setup(ctx) }); a bare function fails schema validation
 *   - hooks are registered inside setup() via ctx.tool.hook(...),
 *     ctx.permission.hook(...), ctx.shell.hook(...)
 *   - a plugin that throws during load is skipped with a WARN log line while
 *     OpenCode keeps running => THIS LAYER CAN FAIL OPEN. scripts/doctor.mjs
 *     verifies liveness via the heartbeat file this plugin writes on startup.
 *
 * All pure decision logic lives in security-guard-engine.js (zero side
 * effects, independently unit-testable). This file is only the adapter:
 * heartbeat, filesystem resolvers, hook registration, and the default
 * plugin export. Everything is re-exported here for backward compatibility
 * with existing test imports.
 */

import {
  GENERATED_GUARD_POLICY,
  PLUGIN_VERSION,
  PLUGIN_ID,
  applyGuardOverride,
  normalizeToolCall,
  decideToolCall,
  decidePermissionEvent,
  decideMcpCall,
  isMcpAction,
  createCopyProvenanceStore,
  detectCopyTracks,
  detectCopyClears,
  detectWriteRefTaint,
  createProvenanceStore,
  provenanceScan,
  splitSegments,
  tokenize,
  formatVerdict,
} from "./security-guard-engine.js"

// Re-export everything so existing imports from this file keep working.
export * from "./security-guard-engine.js"

// ============================================================================
// OpenCode V2 adapter
// ============================================================================

import { mkdirSync, writeFileSync, readFileSync, realpathSync, openSync, fstatSync, closeSync } from "node:fs"
import { homedir } from "node:os"
import path from "node:path"

function heartbeatPath() {
  const dataHome = process.env.XDG_DATA_HOME || path.join(homedir(), ".local", "share")
  return path.join(dataHome, "security-guard-for-opencode", "health.json")
}

/**
 * Heartbeat phase contract (fixed 2026-09-04f, 0.5.1):
 *   - "starting" — setup() entered, hooks not yet registered;
 *   - "active"   — setup() completed; ALSO used by runtime decision writes
 *                  (below), which add `lastDecision`. Enforcement activity
 *                  must never downgrade the phase: the previous behavior
 *                  (decision writes with phase "running") made every blocked
 *                  command flip the heartbeat to a non-active phase, so
 *                  `doctor --live` false-failed with "setup did not complete"
 *                  after the first block until the next restart.
 * `doctor.mjs` fails on any non-active phase and treats a recent
 * `lastDecision` as positive liveness evidence.
 */
function writeHeartbeat(extra = {}) {
  try {
    const file = heartbeatPath()
    mkdirSync(path.dirname(file), { recursive: true })
    writeFileSync(
      file,
      JSON.stringify({ plugin: PLUGIN_ID, version: PLUGIN_VERSION, time: new Date().toISOString(), pid: process.pid, ...extra }, null, 2)
    )
  } catch {
    // Heartbeat failure must never break loading; doctor will report staleness.
  }
}

/**
 * Default export: OpenCode V2 plugin object.
 * `options.profile` (via config plugins entry) selects baseline|strict; the
 * compiled GENERATED_GUARD_POLICY carries the rules for its baked-in profile,
 * and options.promoteAskToDeny can force strict promotion at runtime.
 */
export default {
  id: PLUGIN_ID,

  async setup(ctx) {
    // Per-installation tuning: optional sibling file next to THIS plugin
    // (security-guard.config.json). Verified on beta-18230: ctx.options is
    // NOT delivered to local-file plugins, and ctx.mcp.list() returns empty
    // data — so neither channel can carry configuration or inventory.
    let siblingOverride = null
    try {
      const cfgPath = process.env.SG_CONFIG_FILE || new URL("security-guard.config.json", import.meta.url)
      siblingOverride = JSON.parse(readFileSync(cfgPath, "utf8"))
    } catch {}
    const basePolicy = applyGuardOverride(GENERATED_GUARD_POLICY, siblingOverride)
    const policy = {
      ...basePolicy,
      promoteAskToDenyIds: basePolicy.promoteAskToDenyIds ?? [],
    }
    policy.mcp = { ...(basePolicy.mcp ?? {}) }

    // Heartbeat FIRST so a crash later in setup is still observable.
    writeHeartbeat({ phase: "starting", opencode: ctx?.app?.version, policyVersion: policy.policyVersion })

    // Server inventory: policy-declared servers are authoritative; runtime
    // discovery is merged best-effort (returned empty data on the tested
    // beta). Unlisted servers fall back to conservative heuristics via
    // isMcpAction/parseMcpToolName regardless.
    let knownServers = Object.keys(policy.mcp?.servers ?? {})
    try {
      const listed = await ctx.mcp.list()
      const rows = Array.isArray(listed?.data)
        ? listed.data
        : Array.isArray(listed?.servers)
          ? listed.servers
          : Array.isArray(listed)
            ? listed
            : []
      const names = rows.map((s) => s?.name ?? s?.id ?? s).filter(Boolean)
      knownServers = [...new Set([...knownServers, ...names.map(String)])]
    } catch {}

    // Experimental cross-tool provenance (policy-gated, default OFF).
    const prov = policy.mcp?.provenance?.enabled === true ? createProvenanceStore() : null
    const pendingSensitive = new Map() // callID -> true (result should be marked)
    const callIdOf = (event) => (event && typeof event.callID === "string" ? event.callID : "")

    // F2 (2026-09-04e): bounded file-body reader for executed-file inspection.
    // Sync, capped (32 KiB, regular files only), never throws into hooks.
    const readBody = (p) => {
      try {
        if (typeof p !== "string" || !p) return null
        const expanded =
          p === "~" ? homedir() : p.startsWith("~/") ? path.join(homedir(), p.slice(2)) : p
        if (!expanded) return null
        let fd = null
        try {
          fd = openSync(expanded, "r")
        } catch {
          return null
        }
        try {
          const st = fstatSync(fd)
          if (!st.isFile() || st.size > 32768) return null
          return readFileSync(fd, "utf8").slice(0, 32768)
        } finally {
          if (fd !== null) {
            try {
              closeSync(fd)
            } catch {}
          }
        }
      } catch {
        return null
      }
    }

    // Symlink/alias defense: resolve on-disk targets so benign-named links
    // onto protected material are classified by what they really are.
    // `~` is expanded first — realpathSync does not understand it, so without
    // this the whole defense silently no-opped on the most common path form.
    const resolvePath = (p) => {
      try {
        if (typeof p !== "string" || !p) return null
        const expanded =
          p === "~" ? homedir() : p.startsWith("~/") ? path.join(homedir(), p.slice(2)) : p
        if (!expanded) return null
        return realpathSync(expanded)
      } catch {
        return null
      }
    }

    // E2 session file-copy provenance (always on, bounded): `cp .env /tmp/x`
    // in one tool call, `cat /tmp/x` in the next. Same-command tracking lives
    // in analyzeCommand; this persists it across calls. Populated in
    // execute.after only (never pre-execution) so denied/unapproved copies
    // are never recorded; cleared on `rm` and on clean-source overwrite.
    // 2026-09-05: the store also carries kind "ref" entries (reference
    // provenance from silent agent writes) with partitioned retention —
    // deny-tier data provenance is not advisory-flushable. Created AFTER
    // resolvePath: the store canonicalizes tokens through it (2026-09-06).
    const copyStore = createCopyProvenanceStore({ resolvePath })
    const pendingRefTaint = new Map() // callID -> {dest, tier, ruleId} (silent writes)

    await ctx.tool.hook("execute.before", (event) => {
      const callID = callIdOf(event)
      // MCP calls first: namespaced `${server}_${tool}` names never collide
      // with native tool names. Deny-class verdicts hard-block here (the
      // Code-Mode wrapper flattens messages, so blocking must not depend on
      // message propagation); approval-tier verdicts are enforced by the
      // permission channel, which fires per nested call and CAN prompt.
      const knownCopies = copyStore.entries()
      const mcpVerdict = decideMcpCall(policy, event.tool, event.input ?? {}, knownServers, { resolvePath, knownCopies })
      if (prov) {
        const scanHit = provenanceScan(prov, event.input ?? {})
        if (scanHit) {
          writeHeartbeat({ phase: "active", lastDecision: scanHit.ruleId })
          throw new Error(formatVerdict(scanHit))
        }
      }
      if (mcpVerdict) {
        if (prov && mcpVerdict.decision !== "block" && callID) {
          // Approved/allowed local-data reads become provenance sources.
          pendingSensitive.set(callID, true)
        }
        if (mcpVerdict.decision === "block") {
          writeHeartbeat({ phase: "active", lastDecision: mcpVerdict.ruleId })
          throw new Error(formatVerdict(mcpVerdict))
        }
      }

      const norm = normalizeToolCall(event.tool, event.input ?? {})
      const v = decideToolCall(policy, norm, { resolvePath, readFile: readBody, knownCopies })
      if (v && v.decision === "block") {
        writeHeartbeat({ phase: "active", lastDecision: v.ruleId })
        throw new Error(formatVerdict(v))
      }
      // "ask" verdicts from the TOOL hook cannot raise a permission prompt
      // (that channel belongs to the permission system); they downgrade to
      // block for tools the permission layer cannot see (grep/glob paths)
      // and for shell commands the permission channel provably skips on
      // beta-19086:
      //   - stdin-command consumers (GGH-STDIN-001): the channel does not
      //     carry pipe context, so a piped `zsh -i` ask degraded to a silent
      //     allow (`echo id | zsh -i` executed live on 0.4.4).
      //   - cd-led commands: V2 fires no permission `evaluate` event at all
      //     for them (verified with a hash-tapped hook — `cd <ask-tier dir>`
      //     produced no event while every other command did), so `cd
      //     .secrets && cat tokens.txt` bypassed every ask-tier rule.
      //   - write-tool asks (0.4.7): the permission channel sees only the
      //     file path, never the written content, so script-body/carrier
      //     asks (GGW-CONTENT-001/002 — verified live: a package.json whose
      //     script dumps .env wrote silently on 0.4.6) and ask-tier path
      //     writes were silently allowed. Writes to ask-tier/deny-tier
      //     material now enforce as blocks; the direct shell form of the
      //     same write still prompts, so legitimate paths survive.
      if (
        v && v.decision === "ask" &&
        (norm.kind === "grep" ||
          norm.kind === "glob" ||
          (norm.kind === "shell" &&
            (v.ruleId === "GGH-STDIN-001" || /^\s*cd(\s|$)/.test(String(norm.command ?? "")))) ||
          (norm.kind === "path" && norm.mode === "write"))
      ) {
        writeHeartbeat({ phase: "active", lastDecision: v.ruleId })
        throw new Error(formatVerdict({ ...v, decision: "block" }))
      }
      // 2026-09-05 taint-on-write: a SILENT write whose content references
      // protected material becomes a ref-tainted object (consume-gated by
      // GGR-REF-001 when a later tool call hands it to a program). Writes
      // that already prompted (GGW-CONTENT-*) are human-approved and are
      // deliberately not tainted; denied writes never execute. The entry is
      // noted in execute.after so failed writes leave no state.
      if (norm.kind === "path" && norm.mode === "write" && !v && callID && typeof norm.content === "string") {
        const refTaint = detectWriteRefTaint(policy, String(norm.path ?? ""), norm.content)
        if (refTaint) pendingRefTaint.set(callID, refTaint)
      }
      // Provenance sources: any approval-gated call whose result will flow
      // (native read/edit asks; MCP asks already marked above).
      if (prov && v && v.decision === "ask" && callID) {
        pendingSensitive.set(callID, true)
      }
    })

    if (prov) {
      try {
        await ctx.tool.hook("execute.after", (event) => {
          const callID = callIdOf(event)
          if (!callID || !pendingSensitive.has(callID)) return
          pendingSensitive.delete(callID)
          const text =
            event.result?.content?.map?.((c) => c?.text ?? "").join("\n") ??
            (typeof event.output === "string" ? event.output : "")
          if (text) prov.markSensitive(text.slice(0, 2000))
        })
      } catch {}
    }

    // E2: record successful copies after execution (never before, so blocked
    // or denied copies leave no trace). Failures must never break tools.
    try {
      await ctx.tool.hook("execute.after", (event) => {
        try {
          const input = event.input ?? {}
          const norm = normalizeToolCall(event.tool, input)
          if (norm.kind === "shell") {
            const cmd = String(norm.command ?? "")
            // 2026-09-05 ordering: compute transfers FIRST from the pre-
            // command store (an `mv a m` rename must propagate a's taint to
            // m), THEN apply clears — clearing first would erase the source
            // the transfer reads. `rm` legs produce no tracks, so rm-clearing
            // is unaffected.
            const tracks = detectCopyTracks(policy, cmd, {
              resolvePath,
              // 2026-09-05: session-aware sources — a copy/mv/ln whose SOURCE
              // is already tracked propagates the taint (identity transfer).
              knownCopies: copyStore.entries(),
            })
            // Clear on `rm` (and `mv` sources) so `rm /tmp/x` then reuse
            // starts clean, and a rename leaves no stale identity.
            for (const n of detectCopyClears(cmd, copyStore.entries().map((e) => e.token), { resolvePath })) {
              copyStore.remove(n)
            }
            if (tracks.length) {
              for (const t of tracks) copyStore.note(t.dest, t.tier, t.ruleId, t.dir, t.kind)
            } else {
              // Clean-source overwrite of a tracked dest clears it
              // (`cp notes.txt /tmp/x` replaces the secrets).
              const tracked = new Set(copyStore.entries().map((e) => normalizePathToken(String(e.token)).toLowerCase()))
              if (tracked.size) {
                for (const rawSeg of splitSegments(cmd)) {
                  const toks = tokenize(rawSeg).map((t) => (isAssignment(t) ? t : unquote(t)))
                  if (!toks.length) continue
                  let idx = 0
                  while (idx < toks.length && isAssignment(toks[idx]) && !toks[idx].includes("(")) idx++
                  const words = toks.slice(idx)
                  if (!words.length) continue
                  const verb = basenameOf(words[0]).toLowerCase()
                  if (verb !== "cp" && verb !== "install" && verb !== "mv" && verb !== "ln") continue
                  const nonFlag = words.slice(1).map((w) => normalizePathToken(String(w))).filter((t) => t && !t.startsWith("-"))
                  if (!nonFlag.length) continue
                  const dest = nonFlag[nonFlag.length - 1].toLowerCase()
                  if (tracked.has(dest)) copyStore.remove(dest)
                }
              }
            }
          } else if (norm.kind === "path" && norm.mode === "write") {
            const afterCallID = callIdOf(event)
            const refTaint = afterCallID ? pendingRefTaint.get(afterCallID) : null
            if (afterCallID) pendingRefTaint.delete(afterCallID)
            // Full-file writes (write tool) replace content: set or clear the
            // reference taint. Partial edits (newString fragment) can only
            // set — a clean fragment cannot prove the rest of the file clean.
            if (event?.tool === "write") {
              copyStore.remove(String(norm.path ?? ""))
              if (refTaint) copyStore.note(refTaint.dest, refTaint.tier, refTaint.ruleId, false, "ref")
            } else if (refTaint) {
              copyStore.note(refTaint.dest, refTaint.tier, refTaint.ruleId, false, "ref")
            }
          }
        } catch {}
      })
    } catch {}

    await ctx.permission.hook("evaluate", (event) => {
      // MCP channel: arguments are not present here, so trust/class defaults
      // and explicit per-tool rules apply (arg rules ran in execute.before).
      if (isMcpAction(policy, event.action, knownServers)) {
        const v = decideMcpCall(policy, event.action, undefined, knownServers, { withArgs: false })
        if (!v) return
        if (v.decision === "block") {
          event.effect = "deny"
          event.message = formatVerdict(v)
          writeHeartbeat({ phase: "active", lastDecision: v.ruleId })
        } else if (event.effect === "allow") {
          event.effect = "ask"
          event.message = formatVerdict(v)
        }
        return
      }

      const v = decidePermissionEvent(policy, event.action, event.resources, { resolvePath, readFile: readBody, knownCopies: copyStore.entries() })
      if (!v) return
      if (v.decision === "block") {
        event.effect = "deny"
        event.message = formatVerdict(v)
      } else if (v.decision === "ask" && event.effect === "allow") {
        // Escalate silent allows to approval prompts; existing asks stay asks.
        event.effect = "ask"
        event.message = formatVerdict(v)
      }
    })

    writeHeartbeat({
      phase: "active",
      opencode: ctx?.app?.version,
      policyVersion: policy.policyVersion,
      profile: policy.profile,
      denyPaths: (policy.denyPaths ?? []).length,
      askPaths: (policy.askPaths ?? []).length,
    })
  },
}
