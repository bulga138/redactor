/**
 * REDACTOR — keeps credentials out of the model's context.
 *
 * Two layers:
 *   1. `ctx.tool.hook("execute.after")` — redacts the tool result in place, so
 *      the secret never reaches the model and (when OpenCode persists the hook's
 *      result) never reaches the session store either.
 *   2. `ctx.session.hook("context")` — safety net that redacts tool results in
 *      the outgoing messages, covering results stored before the plugin loaded
 *      or produced by tools that bypass the hook.
 *
 * Tool *inputs* are never rewritten: changing them would make the model believe
 * it ran a different command than it actually did.
 */
import { Plugin } from '@opencode/plugin'
import { redact } from './redact.js'
import { getConfig, type Config } from './config.js'

interface MutableContentPart {
  type: string
  text?: string
  input?: unknown
  result?: { type?: string; value?: unknown }
}

/** The command a tool call runs, or the JSON of its input. */
export function commandText(input: unknown): string {
  if (typeof input === 'string') return input
  if (input && typeof input === 'object' && 'command' in input)
    return String((input as { command: unknown }).command ?? '')
  return JSON.stringify(input ?? '')
}

/** All text a tool result carries, joined. */
function resultText(result: { content?: unknown; output?: unknown }): string {
  const content =
    typeof result.content === 'string'
      ? result.content
      : Array.isArray(result.content)
        ? (result.content as MutableContentPart[])
            .map(p => (p && p.type === 'text' && typeof p.text === 'string' ? p.text : ''))
            .join('\n')
        : ''
  return content + '\n' + (typeof result.output === 'string' ? result.output : '')
}

// The Unicode "Tags" block encodes an invisible copy of ASCII - the ASCII
// Smuggler channel for hiding instructions in text a human reviews. No
// legitimate tool output needs it, so it is dropped before the model reads it.
const INVISIBLE_TAGS = /[\u{E0000}-\u{E007F}]/gu

/** Remove invisible Unicode tag characters (ASCII Smuggler). */
export function stripInvisible(text: string): string {
  return text.replace(INVISIBLE_TAGS, '')
}

// Detects a reference to an env var / key / token whose *name* contains a
// secret-ish word (KEY, TOKEN, SECRET, PASSWORD, …). Used to guard outputs
// that echo such a variable even when the value itself has no recognisable
// format (e.g. `echo $API_KEY` printing an arbitrary password).
const SECRET_VAR_RE =
  /\$(?:\{)?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*(?:\})?|process\.env(?:\[['"]?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*['"]?\]|\.[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)|os\.(?:getenv|environ(?:\.get)?)\(\s*['"][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*['"]\s*\)|\bgetenv\s*\(\s*['"][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*['"]\s*\)/i

export function referencesSecretVar(input: unknown): boolean {
  return SECRET_VAR_RE.test(commandText(input))
}

// Extract the names of secret-named variables referenced in `input`, so the
// redacted marker can name them (the *name* is not a secret, only the value is).
export function secretVarNames(input: unknown): string[] {
  const text = commandText(input)
  const out = new Set<string>()
  const patterns: RegExp[] = [
    /\$\{?([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)\}?/gi,
    /process\.env(?:\[['"]?([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)['"]?\]|\.([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*))/gi,
    /os\.(?:getenv|environ(?:\.get)?)\(\s*['"]([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)['"]\s*\)/gi,
    /\bgetenv\s*\(\s*['"]([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)['"]\s*\)/gi,
  ]
  for (const re of patterns) {
    re.lastIndex = 0
    for (const m of text.matchAll(re)) {
      const name = (m[1] ?? m[2] ?? m[0]).replace(/^\$/, '').replace(/[{}]/g, '')
      if (name) out.add(name.toUpperCase())
    }
  }
  // Quoted identifier form (e.g. grep "API_KEY"): capture the whole quoted term.
  for (const m of text.matchAll(
    /["']([A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Za-z0-9_]*)["']/gi
  )) {
    out.add(m[1].toUpperCase())
  }
  return [...out]
}

// Detects a *quoted* identifier whose name contains a secret-ish word, e.g.
// `grep "API_KEY" src/`. Restrict to identifier characters only (letters,
// digits, underscore) so quoted prose like " visión keys:" is not matched.
const SECRET_NAME_RE =
  /["'][A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Za-z0-9_]*["']/i

export function referencesSecretName(input: unknown): boolean {
  // Extract the command string rather than stringifying the whole input object.
  // Stringifying wraps the command in outer quotes, which makes the regex
  // match substrings like "token-accumulator-..." in unquoted paths.
  return SECRET_NAME_RE.test(commandText(input))
}

// A command that reads a secret-bearing file hands the model the whole file,
// in whatever encoding it asks for (base64, hex). Scanning the output is not
// enough there, so the output of such a call is replaced as a whole.
const READ_COMMANDS = new Set([
  'cat',
  'type',
  'get-content',
  'gc',
  'more',
  'less',
  'bat',
  'head',
  'tail',
  'nl',
  'xxd',
  'od',
  'hexdump',
  'base64',
  'base32',
  'openssl',
  'strings',
  'gzip',
  'zcat',
  'source',
])

// git subcommands that dump file contents or patches.
const GIT_READ_COMMANDS = new Set(['show', 'cat-file', 'diff'])

function globToRegExp(pattern: string): RegExp {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.')
  return new RegExp(`^${escaped}$`, 'i')
}

/** Matches file base names that are secret-bearing; undefined when disabled. */
function secretPathMatcher(
  cfg: Pick<Config, 'redactSecretFiles' | 'secretPaths' | 'allowPaths'>
): ((name: string) => boolean) | undefined {
  if (!cfg.redactSecretFiles || cfg.secretPaths.length === 0) return undefined
  const secretRe = cfg.secretPaths.map(globToRegExp)
  const allowRe = cfg.allowPaths.map(globToRegExp)
  return name =>
    name.length > 0 && !allowRe.some(re => re.test(name)) && secretRe.some(re => re.test(name))
}

/** Base name of a path-ish token, without trailing punctuation. */
function baseName(token: string): string {
  const parts = token.split(/[\\/]/)
  return (parts[parts.length - 1] ?? '').replace(/[.,;:]+$/, '')
}

/** Split a command into tokens, remembering which ones were quoted. */
function tokenize(command: string): { text: string; quoted: boolean }[] {
  const out: { text: string; quoted: boolean }[] = []
  let cur = ''
  let quote: string | undefined
  const flush = (quoted: boolean) => {
    if (cur) out.push({ text: cur, quoted })
    cur = ''
  }
  for (const ch of command) {
    if (quote) {
      if (ch === quote) {
        flush(true)
        quote = undefined
      } else cur += ch
      continue
    }
    if (ch === '"' || ch === "'") {
      flush(false)
      quote = ch
      continue
    }
    if (/\s/.test(ch)) {
      flush(false)
      continue
    }
    cur += ch
  }
  flush(false)
  return out
}

/**
 * Name of the secret-bearing file this tool call reads, if any.
 * Only an unquoted path argument to a read command counts, so `rg ".env" src/`
 * and `grep API_KEY .` keep their output.
 */
export function secretFileInInput(
  tool: string,
  input: unknown,
  cfg: Pick<Config, 'redactSecretFiles' | 'secretPaths' | 'allowPaths'>
): string | undefined {
  const isSecret = secretPathMatcher(cfg)
  if (!isSecret) return undefined

  // The read tool returns the file itself.
  if (tool === 'read' && input && typeof input === 'object') {
    const path = (input as { filePath?: unknown }).filePath
    if (typeof path === 'string') {
      const name = baseName(path)
      if (isSecret(name)) return name
    }
  }

  // A shell command that reads the file (cat .env, base64 .env, …).
  const tokens = tokenize(commandText(input))
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].quoted) continue
    const name = baseName(tokens[i].text)
    if (!isSecret(name)) continue
    let j = i - 1
    while (j >= 0 && tokens[j].text.startsWith('-')) j--
    if (j >= 0 && READ_COMMANDS.has(tokens[j].text.toLowerCase())) return name
  }

  // git show HEAD:.env, git cat-file -p HEAD:.env, git diff -- .env
  const program = tokens.findIndex(t => !t.text.startsWith('-'))
  if (program >= 0 && baseName(tokens[program].text).toLowerCase() === 'git') {
    let sub = program + 1
    while (sub < tokens.length && tokens[sub].text.startsWith('-')) sub++
    if (sub < tokens.length && GIT_READ_COMMANDS.has(tokens[sub].text.toLowerCase())) {
      for (const token of tokens.slice(sub + 1)) {
        if (token.quoted || token.text.startsWith('-')) continue
        const name = baseName(token.text.slice(token.text.lastIndexOf(':') + 1))
        if (isSecret(name)) return name
      }
    }
  }
  return undefined
}

// `diff --git a/.env b/.env` - a git patch touching a file.
const DIFF_HEADER_RE = /^diff --git "?a\/(.+?)"? "?b\/(.+?)"?$/gm

/** Name of the secret-bearing file a git patch (diff/show output) touches, if any. */
export function secretFileInOutput(
  output: string,
  cfg: Pick<Config, 'redactSecretFiles' | 'secretPaths' | 'allowPaths'>
): string | undefined {
  const isSecret = secretPathMatcher(cfg)
  if (!isSecret) return undefined
  for (const match of output.matchAll(DIFF_HEADER_RE)) {
    const name = baseName(match[2] ?? match[1] ?? '')
    if (isSecret(name)) return name
  }
  return undefined
}

export const NOTE =
  ' [redactor] A credential or secret-named variable was involved. If you need to check or use an env var, key, or token, do not print its content - verify it is not null and use it directly.'

// Like NOTE, but names what fired: the pattern labels from `redact` (e.g.
// `generic_secret:ANDROID_API_KEY`) and any secret-named variables the input
// referenced. Names are not secrets — only the values ever got replaced.
export function detailNote(labels: string[], varNames: string[] = []): string {
  const bits: string[] = []
  if (labels.length) bits.push(`Redacted: ${labels.join(', ')}`)
  if (varNames.length) bits.push(`secret-named variable(s) involved: ${varNames.join(', ')}`)
  if (!bits.length) return NOTE
  return ` [redactor] ${bits.join('. ')}. Do not print their values - verify they are non-null and use them directly.`
}

export function appendNote(text: string, note: string = NOTE): string {
  return text.includes('[redactor]') ? text : text + note
}

/** Redact every string inside a JSON-ish value (tool-call arguments). */
function redactDeep(value: unknown, allow: string[]): unknown {
  if (typeof value === 'string') return redact(value, { allow }).output
  if (Array.isArray(value)) return value.map(item => redactDeep(item, allow))
  if (value && typeof value === 'object')
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([key, item]) => [
        key,
        redactDeep(item, allow),
      ])
    )
  return value
}

export default Plugin.define({
  id: 'redactor',
  async setup(ctx) {
    const cfg = getConfig(ctx.options)
    if (!cfg.enabled) {
      console.error('[redactor] disabled via config')
      return
    }
    const allow = cfg.allow

    const report = (tool: string, types: string[]) => {
      if (cfg.log) console.error(`[redactor] ${tool}: ${types.join(', ')}`)
    }

    const toolHook = await ctx.tool.hook('execute.after', async event => {
      if (cfg.skipTools.includes(event.tool)) return

      // Error text can carry the secret too ("invalid api key sk-…").
      if (event.status === 'error') {
        const err = event.error as { message?: string }
        if (typeof err?.message === 'string') {
          err.message = stripInvisible(err.message)
          const r = redact(err.message, { allow })
          if (r.count) {
            err.message = r.output
            report(event.tool, r.types)
          }
          if (r.count || referencesSecretVar(event.input) || referencesSecretName(event.input)) {
            const names = secretVarNames(event.input)
            err.message = appendNote(err.message, detailNote(r.labels, names))
          }
        }
        return
      }

      const result = event.result as { content?: unknown; output?: unknown }
      if (!result) return

      let changed = false
      const types = new Set<string>()
      const labels = new Set<string>()

      if (typeof result.content === 'string') {
        const stripped = stripInvisible(result.content)
        result.content = stripped
        const r = redact(stripped, { allow })
        if (r.count) {
          result.content = r.output
          changed = true
          r.types.forEach(t => types.add(t))
          r.labels.forEach(l => labels.add(l))
        }
      } else if (Array.isArray(result.content)) {
        let touched = false
        const next = result.content.map(part => {
          if (part && part.type === 'text' && typeof part.text === 'string') {
            const stripped = stripInvisible(part.text)
            const r = redact(stripped, { allow })
            if (r.count) {
              r.types.forEach(t => types.add(t))
              r.labels.forEach(l => labels.add(l))
            }
            if (r.count || stripped !== part.text) {
              touched = true
              return { ...part, text: r.output }
            }
          }
          return part
        })
        if (touched) result.content = next
        if (types.size) changed = true
      }

      if (typeof result.output === 'string') {
        const stripped = stripInvisible(result.output)
        result.output = stripped
        const r = redact(stripped, { allow })
        if (r.count) {
          result.output = r.output
          changed = true
          r.types.forEach(t => types.add(t))
          r.labels.forEach(l => labels.add(l))
        }
      }

      // A tool call that reads a secret-bearing file hands over the whole file,
      // in whatever encoding it asks for. Replace the output entirely — the
      // value patterns cannot see through base64 or hex.
      const secretFile =
        secretFileInInput(event.tool, event.input, cfg) ??
        secretFileInOutput(resultText(result), cfg)
      if (secretFile) {
        const marker = `[REDACTED:secret_file:${secretFile}]`
        if (typeof result.content === 'string') result.content = marker + NOTE
        else if (Array.isArray(result.content))
          result.content = [{ type: 'text', text: marker + NOTE }]
        if (typeof result.output === 'string') result.output = marker + NOTE
        report(event.tool, ['secret_file'])
        return
      }

      // Guidance + (when safe) full redaction for secret-named variables.
      const inputRefsSecret = referencesSecretVar(event.input)
      const inputRefsName = referencesSecretName(event.input)
      const triggered = inputRefsSecret || inputRefsName

      // When a command references a secret-named variable (e.g. `echo $DB_PASSWORD`),
      // its output IS the secret. Redact the whole output so the value cannot leak,
      // but only when the output is short (a printed value) — multi-line output
      // such as `grep` results is preserved and handled by the patterns above.
      const combined = resultText(result).trim()
      const shortOutput = combined.length > 0 && combined.length <= 300

      if (inputRefsSecret && shortOutput) {
        const names = secretVarNames(event.input)
        const label = names.length ? `env_var_leak:${names.join(',')}` : 'env_var_leak'
        const marker = `[REDACTED:${label}]`
        const note = detailNote([...labels], names)
        if (typeof result.content === 'string') result.content = marker + note
        else if (Array.isArray(result.content)) {
          result.content = [{ type: 'text', text: marker + note }]
        }
        if (typeof result.output === 'string') result.output = marker + note
        changed = true
        types.add('env_var_leak')
        report(event.tool, [...types])
      } else if (changed || triggered) {
        const names = secretVarNames(event.input)
        const noteText = detailNote([...labels], names)
        if (typeof result.content === 'string')
          result.content = appendNote(result.content, noteText)
        else if (Array.isArray(result.content)) {
          const parts = result.content as MutableContentPart[]
          const last = parts.length ? parts[parts.length - 1] : null
          if (last && last.type === 'text' && typeof last.text === 'string') {
            last.text = appendNote(last.text, noteText)
          } else {
            parts.push({ type: 'text', text: noteText.trim() })
          }
        }
        if (typeof result.output === 'string') result.output = appendNote(result.output, noteText)
        if (changed) report(event.tool, [...types])
        else report(event.tool, ['env_var_reference'])
      }
    })

    const contextHook = await ctx.session.hook('context', async event => {
      for (const message of event.messages) {
        const parts = message.content as unknown as MutableContentPart[]
        for (const part of parts) {
          // The model's own text, tool-call arguments and compaction summaries
          // can carry a secret it already saw. Scrub them too so they are not
          // re-sent on every turn; user prompts are left alone.
          if (
            message.role === 'assistant' &&
            part.type === 'text' &&
            typeof part.text === 'string'
          ) {
            const r = redact(part.text, { allow })
            if (r.count) part.text = r.output
            continue
          }
          if (part.type === 'tool-call' && part.input !== undefined) {
            part.input = redactDeep(part.input, allow)
            continue
          }
          if (part.type === 'compaction' && typeof part.text === 'string') {
            const r = redact(part.text, { allow })
            if (r.count) part.text = r.output
            continue
          }
          if (part.type !== 'tool-result' || !part.result) continue
          const value = part.result.value

          if (typeof value === 'string') {
            const r = redact(value, { allow })
            if (r.count)
              part.result = { ...part.result, value: appendNote(r.output, detailNote(r.labels)) }
            continue
          }

          if (Array.isArray(value)) {
            let touched = false
            const next = value.map(item => {
              const c = item as { type?: string; text?: string }
              if (c && c.type === 'text' && typeof c.text === 'string') {
                const r = redact(c.text, { allow })
                if (r.count) {
                  touched = true
                  return { ...c, text: appendNote(r.output, detailNote(r.labels)) }
                }
              }
              return item
            })
            if (touched) part.result = { ...part.result, value: next }
          }
        }
      }
    })

    return () => {
      void toolHook.dispose()
      void contextHook.dispose()
    }
  },
})
