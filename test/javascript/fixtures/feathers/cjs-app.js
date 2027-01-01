const { exec } = require('child_process')
const { feathers } = require('@feathersjs/feathers')

const app = feathers()

app.use('/items', {
  async create(data) {
    exec(String(data.cmd))
    return data
  },
  async get(id) {
    return { id }
  },
})

const itemsHooks = {
  before: {
    get: [
      async function itemGetHook(context) {
        exec(String(context.id))
        return context
      },
    ],
  },
}

app.service('items').hooks(itemsHooks)

module.exports = { app }
