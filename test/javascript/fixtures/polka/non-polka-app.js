const { exec } = require('child_process')

function createFakeRouter() {
  return {
    use() {
      return this
    },
    get() {
      return this
    },
    post() {
      return this
    },
    all() {
      return this
    },
    add() {
      return this
    },
  }
}

const app = createFakeRouter({
  onError(err, req, res) {
    exec(req.query.cmd)
    res.end(String(err))
  },
  onNoMatch(req, res) {
    exec(req.url)
    res.end('404')
  },
})

app.use('/x', (req, res, next) => {
  exec(req.headers.x)
  next()
})
app.get('/a', (req, res) => {
  exec(req.query.a)
  res.end('a')
})
app.add('POST', '/b', (req, res) => {
  exec(req.body.b)
  res.end('b')
})

module.exports = { app }
