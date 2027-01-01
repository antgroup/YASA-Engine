const express = require('express')
const got = require('got')
const ky = require('ky')

const app = express()

function gotCall(req, res) {
  return got(req.query.url)
}

function gotGet(req, res) {
  return got.get(req.query.url)
}

function gotPost(req, res) {
  return got.post(req.query.url)
}

function kyCall(req, res) {
  return ky(req.query.url)
}

function kyGet(req, res) {
  return ky.get(req.query.url)
}

function kyPost(req, res) {
  return ky.post(req.query.url)
}

function safeTarget(req, res) {
  return got.get('https://example.com/health') // SAFE_TARGET
}

app.get('/got', gotCall)
app.get('/got-get', gotGet)
app.get('/got-post', gotPost)
app.get('/ky', kyCall)
app.get('/ky-get', kyGet)
app.get('/ky-post', kyPost)
app.get('/safe', safeTarget)

module.exports = app
