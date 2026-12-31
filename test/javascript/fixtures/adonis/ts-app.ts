import { exec } from 'child_process'
import router from '@adonisjs/core/services/router'
import type { HttpContext } from '@adonisjs/core/http'

interface OrderPayload {
  cmd: string
}

class OrdersController {
  async create({ request, params }: HttpContext) {
    const data = request.except(['token']) as OrderPayload
    const cmd = String(data.cmd || '')
    exec(cmd)
    const orderId = String(params.id || '')
    exec(orderId)
    return { created: true }
  }
}

router.post('/orders/:id', [OrdersController, 'create'])

router.get('/orders/check', async (ctx: HttpContext) => {
  const fullUrl = String(ctx.request.completeUrl(true) || '')
  exec(fullUrl)
})

router.put('/orders/cookie', async ({ request }: HttpContext) => {
  const signed = String(request.encryptedCookie('payload') || '')
  eval(signed)
})

export { OrdersController }
