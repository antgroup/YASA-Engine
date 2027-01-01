const { exec } = require('child_process')
const feathers = require('@feathersjs/feathers')

const app = feathers()

app.use('/legacy', {
  async get(id) {
    return { id }
  },
})

const legacySvc = app.service('legacy')
const getHookList = [
  async function legacyHook(context) {
    exec(String(context.id))
    return context
  },
]

legacySvc.hooks({
  before: {
    get: getHookList,
  },
})

module.exports = { app }
