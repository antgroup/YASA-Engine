import { exec } from 'child_process'
import { feathers } from '@feathersjs/feathers'

const app = feathers()

const unmountedService = {
  async create(data, params) {
    exec(String(data.cmd))
    exec(String(params.query.cmd))
    return data
  },
}

class UnmountedClass {
  async get(id) {
    exec(String(id))
    return { id }
  }
}

app.use('/safe', {
  async find(params) {
    exec(String(params.provider))
    exec(String(params.authenticated))
    exec('echo literal-safe')
    return []
  },
  async get(id) {
    {
      const id = 'rebound-safe'
      exec(id)
    }
    return { id: 'ok' }
  },
  async create(data, params) {
    let payload = data
    if (params.provider) {
      payload = { cmd: 'safe-branch-a' }
    } else {
      payload = { cmd: 'safe-branch-b' }
    }
    exec(String(payload.cmd))
    const inner = (data) => {
      exec(String(data.cmd))
    }
    inner({ cmd: 'safe-nested' })
    return { ok: true }
  },
  async update(id, data, params) {
    return { id, ok: Boolean(data && params) }
  },
})

app.service('safe').hooks({
  before: {
    all: [
      async (context) => {
        exec(String(context.params.provider))
        exec(String(context.params.authenticated))
        exec(String(context.arguments[2]?.provider ?? ''))
        return context
      },
    ],
    create: [
      async (context) => {
        exec(String(context.id ?? ''))
        exec(String(context.arguments[1]?.provider ?? ''))
        return context
      },
    ],
    find: [
      async (context) => {
        exec(String(context.id ?? ''))
        exec(String(context.data?.cmd ?? ''))
        exec(String(context.arguments[0]?.provider ?? ''))
        const args = context.arguments
        exec(String(args[0]?.authenticated ?? ''))
        const [firstArg] = context.arguments
        exec(String(firstArg?.provider ?? ''))
        return context
      },
    ],
  },
})

export { app, unmountedService, UnmountedClass }
