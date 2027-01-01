import Hapi, { Request, ResponseToolkit } from '@hapi/hapi'
import { exec } from 'child_process'

const srv = Hapi.server({ port: 5000 })

srv.route({
  method: 'POST',
  path: '/ts/{id}',
  handler: async (request: Request, h: ResponseToolkit) => {
    const { payload, params } = request
    const cmd: string = (payload as any).cmd
    exec(cmd)
    return h.response({ id: (params as any).id })
  },
})

srv.ext({
  type: 'onPreAuth',
  method: (request: Request, h: ResponseToolkit) => {
    exec((request.raw.req as any).url)
    return h.continue
  },
})

srv.register({
  name: 'ts-inline-plugin',
  register: async (server: any) => {
    server.route({
      method: 'GET',
      path: '/ts-plugin',
      handler(req: Request) {
        eval((req.query as any).code)
        return 'ok'
      },
    })
  },
})
