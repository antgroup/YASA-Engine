async function navigateTaintedUrl(req, res, page) {
  const targetUrl = req.query.url
  return page.goto(targetUrl, { waitUntil: 'networkidle' })
}

async function navigateSafeConstantUrl(req, res, page) {
  const customTimeout = req.query.timeout
  return page.goto('https://example.com/health', { timeout: customTimeout })
}

module.exports = {
  navigateTaintedUrl,
  navigateSafeConstantUrl,
}
