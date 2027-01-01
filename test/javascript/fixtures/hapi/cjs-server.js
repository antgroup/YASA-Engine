const Hapi = require('@hapi/hapi')
const HapiLegacy = require('hapi')
const { server: createServer, Server: HapiServer } = require('@hapi/hapi')
const { exec } = require('child_process')

const s1 = Hapi.server({ port: 3000 })
const s2 = createServer({ port: 3001 })
const s3 = new HapiLegacy.Server({ port: 3002 })
const s4 = new HapiServer({ port: 3003 })

function preCheck(request, h) {
  exec(request.headers['x-pre-cmd'])
  return h.continue
}

s1.route({
  method: 'GET',
  path: '/shorthand',
  handler(request, h) {
    const { query, payload, params, headers } = request
    exec(query.cmd)
    return h.response({ ok: Boolean(payload || params || headers) })
  },
  options: {
    pre: [
      {
        method: (request, h) => {
          eval(request.state.session)
          return h.continue
        },
      },
      preCheck,
    ],
  },
})

s2.route([
  {
    method: 'POST',
    path: '/arr-one/{id}',
    handler: async (request, h) => {
      exec(request.payload.cmd)
      return { ok: true }
    },
    config: {
      pre: [
        {
          method(request, h) {
            exec(request.params.id)
            return h.continue
          },
        },
      ],
    },
  },
])

s3.route({
  method: 'GET',
  path: '/path',
  handler: (request) => {
    exec(request.path)
    return 'ok'
  },
})

s4.route({
  method: 'GET',
  path: '/url',
  handler: (request) => {
    exec(request.url)
    return 'ok'
  },
})
