import { exec } from 'child_process'
import { feathers } from '@feathersjs/feathers'
import express from '@feathersjs/express'

const app = express(feathers())

app.use(express.json())

app.use((req, _res, next) => {
  const cookies = {}
  const rawCookie = req.headers && req.headers.cookie ? String(req.headers.cookie) : ''
  for (const part of rawCookie.split(';')) {
    const eqIdx = part.indexOf('=')
    if (eqIdx > 0) {
      const key = part.slice(0, eqIdx).trim()
      const val = part.slice(eqIdx + 1).trim()
      cookies[key] = decodeURIComponent(val)
    }
  }
  req.cookies = cookies
  req.feathers = {
    ...req.feathers,
    headers: req.headers,
    body: req.body,
    cookies: req.cookies,
  }
  next()
})

app.configure(express.rest())

const messagesService = {
  async find(params) {
    exec(String(params.query.cmd))
    return []
  },
  async get(id, params) {
    exec(String(id))
    exec(String(params.headers['x-cmd']))
    return { id }
  },
  async create(data, params) {
    exec(String(data.command))
    exec(String(params.route.slug))
    return data
  },
  async update(id, data, params) {
    exec(String(id))
    exec(String(data))
    exec(String(params.body.extra))
    return data
  },
  async patch(id, data, params) {
    exec(String(data.patchCmd))
    exec(String(params.cookies.sessionCmd))
    return { id }
  },
  async remove(id, params) {
    exec(String(id))
    return { id, ok: Boolean(params) }
  },
}

app.use('/orgs/:slug/messages', messagesService)

app.hooks({
  before: {
    all: [
      async (context) => {
        exec(String(context.params.query.hookCmd))
        return context
      },
    ],
  },
})

app.service('orgs/:slug/messages').hooks({
  before: {
    create: [
      async (context) => {
        exec(String(context.data.cmd))
        exec(String(context.arguments[0]))
        return context
      },
    ],
    remove: [
      async (context) => {
        exec(String(context.id))
        return context
      },
    ],
  },
  after: {
    find: [
      async ({ params: { headers } }) => {
        exec(String(headers['x-after']))
      },
    ],
  },
  around: {
    patch: [
      async (context, next) => {
        exec(String(context.params.route.slug))
        return next()
      },
    ],
  },
})

export { app }
