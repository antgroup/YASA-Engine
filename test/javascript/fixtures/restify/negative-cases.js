const restify = require('restify')
const { exec } = require('child_process')

class CustomServer {
  get(path, fn) {
    return fn
  }
  use(fn) {
    return fn
  }
  pre(fn) {
    return fn
  }
}

function fakeFactory() {
  return new CustomServer()
}

const map = new Map()
map.get('key', (req) => {
  exec(req.query.cmd)
})

const fakeServer = fakeFactory()
fakeServer.get('/fake', (req) => {
  exec(req.query.cmd)
})
fakeServer.use((req) => {
  exec(req.headers['x-cmd'])
})

let maybeServer = new CustomServer()
function neverCalledInit() {
  maybeServer = restify.createServer()
}
maybeServer.get('/uncalled', (req) => {
  exec(req.query.cmd)
})

const realServer = restify.createServer()
const internalObj = { query: { cmd: 'safe' } }

realServer.get('/safe', (req, res, next) => {
  const unused = req.query.unused
  const unusedLen = String(unused || '').length
  exec('echo safe')
  exec(req.method)
  exec(req.server)
  exec(req.log)
  exec(res)
  function inner(req) {
    exec(req.query.cmd)
  }
  inner(internalObj)
  {
    const req = internalObj
    exec(req.query.cmd)
  }
  res.send({ ok: true, count: 1 })
  return next(unusedLen >= 0)
})
