import { exec } from 'child_process'
import { feathers } from '@feathersjs/feathers'

class TasksService {
  async find({ query }) {
    const cmd = query.run
    exec(String(cmd))
    return []
  }

  async get(id, _params) {
    const rawId = id
    exec(String(rawId))
    return { id }
  }

  async create(data, params) {
    let target = data
    switch (params.query.mode) {
      case 'direct':
        target = data
        break
      case 'safe':
        target = { cmd: 'echo safe' }
        break
      default:
        target = data
    }
    exec(String(target.cmd))
    return { ok: true }
  }

  async patch(id, data, params) {
    const { cmd } = data
    if (params.headers['x-run']) {
      eval(String(cmd))
    }
    return { id }
  }

  helperIgnored(data) {
    exec(String(data.cmd))
  }
}

const app = feathers()
app.use('/tasks', new TasksService())

export { app, TasksService }
