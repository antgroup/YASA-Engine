const restify = require('restify')
const { createServer: makeServer } = require('restify')
const { exec } = require('child_process')

function buildServer() {
  const created = restify.createServer({ name: 'factory-app' })
  return created
}

const server = restify.createServer({ name: 'cjs-app' })
server.use(restify.plugins.queryParser())
server.use(restify.plugins.bodyParser())
server.use(restify.plugins.authorizationParser())

const aliasServer = makeServer({ name: 'alias-app' })
aliasServer.use(restify.plugins.bodyParser())

const factoryServer = buildServer()

function runHelper(cmd) {
  exec(cmd)
}

function preAuth(req, res, next) {
  exec(req.header('x-pre-cmd'))
  return next()
}

function chainMw(req, res, next) {
  exec(req.headers['x-mw-cmd'])
  return next()
}

server.pre(preAuth)

server.use((req, res, next) => {
  exec(req.href())
  return next()
})

server.get('/items/:id', (req, res, next) => {
  exec(req.params.id)
  return next()
})

server.post({ path: '/submit', version: '1.0.0' }, chainMw, (req, res, next) => {
  exec(req.body.cmd)
  return next()
})

server.put('/update', [
  (req, res, next) => {
    exec(req.query.cmd)
    return next()
  },
])

server.patch('/patch', (req, res, next) => {
  eval(req.rawBody)
  return next()
})

server.del('/delete', (req, res, next) => {
  exec(req.path())
  return next()
})

server.head('/head', (req, res, next) => {
  exec(req.username)
  return next()
})

server.opts('/opts', (req, res, next) => {
  exec(req.authorization.credentials)
  return next()
})

aliasServer.get('/files', (req, res, next) => {
  exec(req.files.upload.name)
  return next()
})

factoryServer.get('/helper', (req, res, next) => {
  const cmd = req.url
  runHelper(cmd)
  return next()
})
