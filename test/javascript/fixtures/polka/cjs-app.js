const { exec } = require('child_process')
const polka = require('polka')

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

function cookieParser(req, _res, next) {
  const cookies = {}
  const header = req.headers && req.headers.cookie
  if (typeof header === 'string') {
    for (const part of header.split(';')) {
      const idx = part.indexOf('=')
      if (idx > 0) cookies[part.slice(0, idx).trim()] = part.slice(idx + 1).trim()
    }
  }
  req.cookies = cookies
  next()
}

function authMiddleware(req, _res, next) {
  exec(String(req.headers['x-auth'] || ''))
  next()
}

function addHandler(req, res) {
  exec(String(req.body.action || ''))
  res.end('added')
}

function allHandler(req, res) {
  exec(String(req.originalUrl || ''))
  res.end('all')
}

function patchHandler(req, res) {
  exec(String(req.cookies.session || ''))
  res.end('patched')
}

const handlerList = [
  function listMw(req, _res, next) {
    exec(String(req.rawHeaders[0] || ''))
    next()
  },
  function listFinal(req, res) {
    exec(String(req.path || ''))
    res.end('listed')
  },
]

const subApp = polka().get('/items/:id', (req, res) => {
  exec(String(req.params.id || ''))
  res.end('sub')
})

const app = polka({
  onError(err, req, res, _next) {
    exec(String(req.query.errCmd || ''))
    res.statusCode = 500
    res.end(String(err))
  },
  onNoMatch(req, res) {
    exec(String(req.url || ''))
    res.statusCode = 404
    res.end('not found')
  },
})

app
  .use(bodyParser, cookieParser)
  .use('/api', authMiddleware, subApp)
  .get('/boom', (_req, _res, next) => {
    next(new Error('boom'))
  })
  .get('/search', (req, res) => {
    exec(String(req.search || ''))
    res.end('search')
  })
  .post('/path', (req, res) => {
    exec(String(req.path || ''))
    res.end('path')
  })
  .put('/orig', (req, res) => {
    exec(String(req.originalUrl || ''))
    res.end('orig')
  })
  .delete('/del/:id', (req, res) => {
    exec(String(req.params.id || ''))
    res.end('del')
  })
  .patch('/patch', patchHandler)
  .head('/head', (req, res) => {
    exec(String(req.query.h || ''))
    res.end('')
  })
  .options('/opt', (req, res) => {
    exec(String(req.query.o || ''))
    res.end('')
  })
  .connect('/conn', (req, res) => {
    exec(String(req.query.c || ''))
    res.end('')
  })
  .trace('/trace', (req, res) => {
    exec(String(req.query.t || ''))
    res.end('')
  })
  .all('/all', allHandler)
  .add('GET', '/add', addHandler)
  .get('/spread', ...handlerList)

module.exports = { app }
