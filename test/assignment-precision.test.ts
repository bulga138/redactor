import { describe, expect, test } from 'bun:test'
import { redact } from '../src/redact.js'

describe('assignment precision on code', () => {
  test('dotted expression value is left alone', () => {
    const line = 'const token = response.access_token'
    const r = redact(line)
    expect(r.count).toBe(0)
    expect(r.output).toBe(line)
  })

  test('dotted config reference is left alone', () => {
    const line = '? { redactSecretFiles: raw.redactSecretFiles }'
    expect(redact(line).count).toBe(0)
  })

  test('camelCase identifier value is left alone', () => {
    const line = 'const apiKey = cfg.apiKey'
    expect(redact(line).count).toBe(0)
  })

  test('quoted literal is still redacted', () => {
    const r = redact('{"access_token":"abcd1234efgh5678ijkl"}')
    expect(r.count).toBeGreaterThan(0)
    expect(r.output).not.toContain('abcd1234efgh5678ijkl')
  })

  test('uppercase env assignment is still redacted', () => {
    const r = redact('DB_PASSWORD=hunter2')
    expect(r.count).toBeGreaterThan(0)
    expect(r.output).not.toContain('hunter2')
  })

  test('digit-bearing secret value is still redacted', () => {
    const r = redact('api_key = abc123def456ghi789')
    expect(r.count).toBeGreaterThan(0)
    expect(r.output).not.toContain('abc123def456ghi789')
  })
})
