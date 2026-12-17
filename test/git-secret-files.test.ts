import { describe, expect, test } from 'bun:test'
import { secretFileInInput, secretFileInOutput } from '../src/index.js'
import { DEFAULTS } from '../src/config.js'

describe('git secret-file triggers', () => {
  test('git show, cat-file and diff read secret files', () => {
    expect(secretFileInInput('bash', { command: 'git show HEAD:.env' }, DEFAULTS)).toBe('.env')
    expect(secretFileInInput('bash', { command: 'git cat-file -p HEAD:.env' }, DEFAULTS)).toBe(
      '.env'
    )
    expect(secretFileInInput('bash', { command: 'git diff -- .env' }, DEFAULTS)).toBe('.env')
    expect(
      secretFileInInput('bash', { command: 'git show HEAD:config/server.pem' }, DEFAULTS)
    ).toBe('server.pem')
  })

  test('other git commands stay readable', () => {
    expect(secretFileInInput('bash', { command: 'git status' }, DEFAULTS)).toBeUndefined()
    expect(secretFileInInput('bash', { command: 'git log --oneline' }, DEFAULTS)).toBeUndefined()
    expect(
      secretFileInInput('bash', { command: 'git show HEAD:src/app.ts' }, DEFAULTS)
    ).toBeUndefined()
    expect(
      secretFileInInput('bash', { command: 'git show HEAD:.env.example' }, DEFAULTS)
    ).toBeUndefined()
  })

  test('a patch touching a secret file is detected in the output', () => {
    const diff = [
      'diff --git a/src/app.ts b/src/app.ts',
      'index 123..456 100644',
      '--- a/src/app.ts',
      '+++ b/src/app.ts',
      '@@ -1 +1 @@',
      '-const a = 1',
      '+const a = 2',
    ].join('\n')
    expect(secretFileInOutput(diff, DEFAULTS)).toBeUndefined()
    expect(secretFileInOutput(`${diff}\ndiff --git a/.env b/.env\n+API_KEY=x`, DEFAULTS)).toBe(
      '.env'
    )
    expect(
      secretFileInOutput('diff --git "a/config/server.key" "b/config/server.key"', DEFAULTS)
    ).toBe('server.key')
  })

  test('switched off or allowed paths are ignored', () => {
    const off = { ...DEFAULTS, redactSecretFiles: false }
    expect(secretFileInInput('bash', { command: 'git show HEAD:.env' }, off)).toBeUndefined()
    expect(secretFileInOutput('diff --git a/.env b/.env', off)).toBeUndefined()
    expect(secretFileInOutput('diff --git a/.env.example b/.env.example', DEFAULTS)).toBeUndefined()
  })
})
