import Hapi from '@hapi/hapi'
import * as HapiNS from '@hapi/hapi'
import { server as createEsmServer, Server as EsmServer } from '@hapi/hapi'
import { exec } from 'child_process'

const sDefault = Hapi.server({ port: 4000 })
const sStar = new HapiNS.Server({ port: 4001 })
const sNamed = createEsmServer({ port: 4002 })
const sClass = new EsmServer({ port: 4003 })

sDefault.ext('onRequest', (request, h) => {
  exec(request.raw.req.url)
  return h.continue
})

sStar.ext({
  type: 'onPreHandler',
  method: (request, h) => {
    exec(request.headers['x-ext-cmd'])
    return h.continue
  },
})

sNamed.ext([
  {
    type: 'onPostAuth',
    method: async (request, h) => {
      eval(request.query.expr)
      return h.continue
    },
  },
])

const namedPlugin = {
  name: 'named-plugin',
  register: async (server, options) => {
    server.route({
      method: 'GET',
      path: '/plugin-route',
      handler: (req) => {
        exec(req.query.cmd)
        return options
      },
    })
  },
}

sClass.register([{ plugin: namedPlugin, options: { prefix: '/api' } }])
