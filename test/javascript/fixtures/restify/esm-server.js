import restify from 'restify'
import * as restifyNS from 'restify'
import { createServer } from 'restify'
import { exec } from 'child_process'

const sDefault = restify.createServer()
const sStar = restifyNS.createServer()
const sNamed = createServer()

sDefault.use(restify.plugins.queryParser())
sDefault.use(restify.plugins.bodyParser())
sStar.use(restifyNS.plugins.bodyParser())

sDefault
  .use((req, res, next) => {
    exec(req.header('x-esm-cmd'))
    return next()
  })
  .get('/chained/:id', (req, res, next) => {
    const { query, params, body, headers } = req
    exec(query.cmd)
    exec(params.id)
    exec(body.arg)
    exec(headers['x-token'])
    return next()
  })

sStar.post({ path: '/star', version: '2.0.0' }, (req, res, next) => {
  eval(req.body.code)
  return next()
})

const arrowRunner = (val) => {
  exec(val)
}

sNamed.get('/arrow', (req, res, next) => {
  arrowRunner(req.href())
  return next()
})
