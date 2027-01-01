import { exec } from 'child_process'
import { feathers } from '@feathersjs/feathers'
import type { HookContext, Params } from '@feathersjs/feathers'

interface OrderData {
  cmd: string
}

class OrdersService {
  async find(params?: Params): Promise<OrderData[]> {
    const cmd = String(params?.query?.cmd || '')
    exec(cmd)
    return []
  }

  async create(data: OrderData, params?: Params): Promise<OrderData> {
    exec(String(data.cmd))
    exec(String(params?.headers?.['x-order-cmd'] || ''))
    return data
  }
}

const app = feathers()
app.use('/orders', new OrdersService())

app.service('orders').hooks({
  before: {
    create: [
      async (context: HookContext) => {
        const payload = context.data as OrderData
        eval(String(payload.cmd))
        return context
      },
    ],
  },
})

export { app, OrdersService }
