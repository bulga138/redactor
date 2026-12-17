import { beforeEach, describe, expect, test } from 'bun:test'
import plugin from '../src/index.js'
import { resetConfig } from '../src/config.js'

type Handler = (event: any) => unknown

function fakeContext(handlers: Record<string, Handler>) {
  const hook =
    (name: string) =>
    async (_event: string, handler: Handler): Promise<{ dispose(): void }> => {
      handlers[name] = handler
      return { dispose() {} }
    }
  return {
    options: {},
    tool: { hook: hook('tool') },
    session: { hook: hook('context') },
  } as never
}

describe('context hook', () => {
  beforeEach(() => {
    resetConfig()
  })

  test('scrubs assistant text, tool-call arguments and compaction, not user prompts', async () => {
    const handlers: Record<string, Handler> = {}
    const cleanup = await plugin.setup(fakeContext(handlers))
    const context = handlers['context']
    expect(typeof context).toBe('function')

    const messages = [
      {
        role: 'user',
        content: [{ type: 'text', text: 'my password: DB_PASSWORD=hunter2' }],
      },
      {
        role: 'assistant',
        content: [
          { type: 'text', text: 'you can use DB_PASSWORD=hunter2' },
          {
            type: 'tool-call',
            id: 'c1',
            name: 'bash',
            input: { command: 'echo DB_PASSWORD=hunter2' },
          },
          { type: 'compaction', provider: 'test', text: 'DB_PASSWORD=hunter2' },
          {
            type: 'tool-result',
            id: 'c1',
            name: 'bash',
            result: { type: 'text', value: 'DB_PASSWORD=hunter2' },
          },
        ],
      },
    ]

    await context({ messages })

    const [user, assistant] = messages
    // User prompts are left alone; everything the model produced is scrubbed.
    expect(user.content[0].text).toContain('hunter2')
    expect(assistant.content[0].text).not.toContain('hunter2')
    expect(JSON.stringify(assistant.content[1].input)).not.toContain('hunter2')
    expect(JSON.stringify(assistant.content[1].input)).toContain('command')
    expect(assistant.content[2].text).not.toContain('hunter2')
    expect(JSON.stringify(assistant.content[3].result)).not.toContain('hunter2')
    expect(JSON.stringify(assistant.content[3].result)).toContain('[redactor]')

    if (typeof cleanup === 'function') await cleanup()
  })
})
