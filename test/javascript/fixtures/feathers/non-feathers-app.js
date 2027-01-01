import { exec } from 'child_process'
import { feathers } from './local-fake-feathers'

const app = feathers()
app.use('/fake', {
  async create(data) {
    exec(String(data.cmd))
    return data
  },
})

export { app }
