import { exec } from 'child_process'
import polka from 'polka'
import * as polkaNs from 'polka'

function bodyParser(req, _res, next) {
  let raw = ''
  if (typeof req.on === 'function') {
    req.on('data', (chunk) => {
      raw += chunk
    })
    req.on('end', () => {
      try {
        req.body = raw ? JSON.parse(raw) : {}
      } catch (_err) {
        req.body = {}
      }
      next()
    })
    return
  }
  req.body = {}
  next()
}

function namedRoute(req, res) {
  exec(String(req.query.name || ''))
  res.end('named')
}

const controllers = {
  show(req, res) {
    exec(String(req.params.id || ''))
    res.end('show')
  },
}

const sub = polka().get('/nested', (req, res) => {
  exec(String(req.body.nested || ''))
  res.end('nested')
})

const app = polkaNs.default()
app.use(bodyParser)
app.use('/sub', sub)
app.get('/named', namedRoute)
app.get('/ctrl/:id', controllers.show)
app.get('/one', (req, res) => { exec(String(req.query.left || '')); res.end('1') }); app.get('/two', (_req, res) => { res.end('safe') })

export { app }
