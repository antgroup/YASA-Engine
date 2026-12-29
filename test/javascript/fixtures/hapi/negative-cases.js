const Hapi = require('@hapi/hapi')
const { exec } = require('child_process')

class CustomServer {
  route(cfg) {
    return cfg
  }
  ext(event, fn) {
    return fn
  }
  register(plugin) {
    return plugin
  }
}

const fakeServer = new CustomServer()
fakeServer.route({
  method: 'GET',
  path: '/fake',
  handler: (request) => {
    exec(request.query.cmd)
  },
})
fakeServer.ext('onRequest', (request) => {
  exec(request.headers['x-cmd'])
})

let maybeServer = new CustomServer()
function neverCalledInit() {
  maybeServer = Hapi.server({ port: 6000 })
}
maybeServer.route({
  method: 'GET',
  path: '/uncalled',
  handler: (request) => {
    exec(request.query.cmd)
  },
})

const realServer = Hapi.server({ port: 6001 })
const internalObj = { query: { cmd: 'safe' } }

realServer.ext('onPreStart', (request) => {
  exec(request.query.cmd)
})

realServer.route({
  method: 'GET',
  path: '/safe',
  handler: (request, h) => {
    exec('echo safe')
    exec(request.method)
    exec(request.raw.res)
    exec(h)
    function inner(request) {
      exec(request.query.cmd)
    }
    inner(internalObj)
    {
      const request = internalObj
      exec(request.query.cmd)
    }
    return h.response({ ok: true })
  },
})
