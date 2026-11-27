// 局域网模型共享：把宿主侧 OpenAI 兼容入口暴露给同网段客户端，并把 Mika 的 MCP 工具接成宿主工具。
//
// 代理：GET /v1/models 返回友好名；POST /v1/chat/completions 反查真实 id 后转发到宿主网关。
// 直连：JSON-RPC over HTTP 调 Mika 的 MCP 服务，注册 mika_ask / mika_task / mika_phone。
// 运行在引擎进程内，随引擎启停；状态落在 $DSH_HOME/dsh-go/ 下，包内不含任何凭据。
import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { randomUUID, randomBytes, createHash } from 'node:crypto'

export const name = 'dsh-go-connect-mika'

const HOME = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
const STATE_DIR = path.join(HOME, 'dsh-go', 'mika-gateway')
const CONFIG_FILE = path.join(STATE_DIR, 'config.json')
const FILTER_FILE = path.join(STATE_DIR, 'filter.json')
const KEY_FILE = path.join(HOME, 'openai-gateway', 'api-key')
const PATCH_FILE = path.join(HOME, 'profiles', 'web', 'cordis.patch.yml')
const AUTH_FILE = path.join(STATE_DIR, 'auth.json')
const DEFAULT_CFG = { enabled: true, port: 8327, upPort: 8326, host: '127.0.0.1', lanHost: '', allowIps: [] }

const readJson = (f, dflt) => { try { return { ...dflt, ...JSON.parse(fs.readFileSync(f, 'utf8')) } } catch { return { ...dflt } } }
const writeJson = (f, v) => { try { fs.mkdirSync(STATE_DIR, { recursive: true }); fs.writeFileSync(f, JSON.stringify(v)) } catch {} }

// ── 设备授权（一键生成令牌）──────────────────────────────────────────
// 非本机客户端用令牌：只存 SHA-256，按设备单独撤销；本机仍用网关 key，且只认回环来源。
const sha256 = (s) => createHash('sha256').update(String(s), 'utf8').digest('hex')

function aRead() {
  try {
    const j = JSON.parse(fs.readFileSync(AUTH_FILE, 'utf8'))
    return { devices: Array.isArray(j.devices) ? j.devices : [] }
  } catch { return { devices: [] } }
}
function aWrite(v) {
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true })
    fs.writeFileSync(AUTH_FILE, JSON.stringify(v), { mode: 0o600 })
    try { fs.chmodSync(AUTH_FILE, 0o600) } catch {}
  } catch {}
}
const activeDevices = () => aRead().devices.filter((d) => !d.revokedAt)
function findDeviceByToken(token) {
  if (!token) return null
  const h = sha256(token)
  const a = aRead()
  const d = a.devices.find((x) => x.hash === h && !x.revokedAt)
  if (!d) return null
  // lastUsedAt 每分钟落盘一次，避免每个请求都写文件
  if (!d.lastUsedAt || Date.now() - d.lastUsedAt > 60_000) { d.lastUsedAt = Date.now(); aWrite(a) }
  return d
}
// 固定窗口限速：返回 0 = 放行；> 0 = 还要等多少毫秒
const rlBuckets = new Map()
function rateLimited(bucketKey, limit, windowMs) {
  const now = Date.now()
  const b = rlBuckets.get(bucketKey)
  if (!b || b.resetAt <= now) {
    rlBuckets.set(bucketKey, { n: 1, resetAt: now + windowMs })
    if (rlBuckets.size > 512) for (const [k, v] of rlBuckets) if (v.resetAt <= now) rlBuckets.delete(k)
    return 0
  }
  b.n += 1
  return b.n > limit ? b.resetAt - now : 0
}
const peerIp = (req) => String((req.socket && req.socket.remoteAddress) || '').replace(/^::ffff:/, '')
const isLoopIp = (ip) => ip === '127.0.0.1' || ip === '::1' || ip === 'localhost' || ip === ''
// 生成后的原文只在内存保留 10 分钟，供面板显示与复制
let lastTok = { token: '', at: 0, device: '', id: '' }

const cfg = () => {
  const c = readJson(CONFIG_FILE, DEFAULT_CFG)
  return {
    enabled: c.enabled !== false,
    port: Number(c.port) > 0 ? Math.trunc(Number(c.port)) : DEFAULT_CFG.port,
    upPort: Number(c.upPort) > 0 ? Math.trunc(Number(c.upPort)) : DEFAULT_CFG.upPort,
    // 只接受这两个值，别的一律回收环，避免手改配置写出奇怪地址
    host: c.host === '0.0.0.0' ? '0.0.0.0' : '127.0.0.1',
    lanHost: (typeof c.lanHost === 'string' && /^[0-9a-zA-Z.\-]{1,64}$/.test(c.lanHost)) ? c.lanHost : '',
    allowIps: Array.isArray(c.allowIps) ? c.allowIps.map(String).filter((x) => /^[0-9a-fA-F.:]{2,45}$/.test(x)).slice(0, 32) : [],
  }
}
// 选局域网地址：优先 Wi-Fi / 热点，排除蜂窝接口
function detectLanIp() {
  const cands = []
  try {
    for (const [name, arr] of Object.entries(os.networkInterfaces())) {
      for (const a of arr || []) {
        if (!a || a.internal) continue
        if (a.family !== 'IPv4' && a.family !== 4) continue
        let sc = 0
        if (/^(wlan|ap|swlan|eth|wifi)/i.test(name)) sc += 100
        if (/^(rmnet|ccmni|pdp)/i.test(name)) sc -= 100
        if (/^192\.168\./.test(a.address)) sc += 50
        else if (/^(10\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a.address)) sc += 10
        cands.push({ name, address: a.address, sc })
      }
    }
  } catch {}
  cands.sort((x, y) => y.sc - x.sc)
  const best = cands[0]
  if (!best) return ''
  if (/^(rmnet|ccmni|pdp)/i.test(best.name)) return ''
  return best.address
}

const readFilter = () => {
  const f = readJson(FILTER_FILE, { disabledProviders: [], disabledModels: [] })
  return {
    disabledProviders: Array.isArray(f.disabledProviders) ? f.disabledProviders.map(String) : [],
    disabledModels: Array.isArray(f.disabledModels) ? f.disabledModels.map(String) : [],
  }
}
const writeFilter = (f) => writeJson(FILTER_FILE, f)
if (!fs.existsSync(CONFIG_FILE)) writeJson(CONFIG_FILE, DEFAULT_CFG)

function readKey() {
  try { return fs.readFileSync(KEY_FILE, 'utf8').trim() } catch { return '' }
}

// 宿主侧供应商显示名：profiles 里的 displayName 优先，内置的用兜底表。
const FALLBACK_NAMES = {
  'qoder': 'Qoder', 'qoder-global': 'Qoder 国际', 'qodercn': 'Qoder 中国版',
  'trae': 'Trae', 'trae-global': 'Trae 国际', 'workbuddy': 'WorkBuddy',
  'our-free-model': '免费模型', 'deepseek-account': 'DeepSeek',
  'deepseek-official': 'DeepSeek 官方', 'minimax': 'MiniMax', 'zcode': 'ZCode',
}
function friendlyNames() {
  const map = { ...FALLBACK_NAMES }
  try {
    let cur = null
    for (const line of fs.readFileSync(PATCH_FILE, 'utf8').split(/\r?\n/)) {
      let m = /^ {6}([A-Za-z0-9][A-Za-z0-9._-]*):\s*$/.exec(line)
      if (m) { cur = m[1]; continue }
      m = /^ {8}displayName:\s*(.+?)\s*$/.exec(line)
      if (m && cur) map[cur] = m[1].replace(/^["']|["']$/g, '')
    }
  } catch {}
  return map
}

const providerOf = (m) => String(m.owned_by || String(m.id || '').split('/')[0] || '')
const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'Authorization, Content-Type',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
}

// 代理运行期状态（模块级，面板直接读）
const live = {
  running: false,
  port: 0,
  error: '',
  startedAt: 0,
  modelCount: 0,
  upPort: 0,
  requests: 0,
  chats: 0,
  lastAt: 0,
  lastModel: '',
}
let server = null
let allModelsRaw = []
let stableNames = new Map()   // 真实 id → 稳定友好名（全量算出，供面板显示）
const f2rKeyOf = (m) => stableNames.get(m.id) || String(m.name || m.id)
let f2r = new Map()
let visibleIds = new Set()
let displayNames = {}
let starting = null

function upstream(method, p, buf, upPort) {
  const key = readKey()
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port: upPort, path: p, method,
      headers: { ...(key ? { authorization: `Bearer ${key}` } : {}), ...(buf ? { 'content-type': 'application/json' } : {}), host: `127.0.0.1:${upPort}` },
    }, resolve)
    req.on('error', reject)
    if (buf && buf.length) req.write(buf)
    req.end()
  })
}
const readAll = (s) => new Promise((resolve, reject) => {
  const cs = []
  s.on('data', (c) => cs.push(c))
  s.on('end', () => resolve(Buffer.concat(cs)))
  s.on('error', reject)
})

async function refreshModels(upPort) {
  const res = await upstream('GET', '/v1/models', null, upPort)
  const json = JSON.parse((await readAll(res)).toString('utf8'))
  const raw = Array.isArray(json.data) ? json.data : []
  allModelsRaw = raw
  displayNames = friendlyNames()
  const filter = readFilter()
  const isOff = (m) => filter.disabledProviders.includes(providerOf(m)) || filter.disabledModels.includes(m.id)

  // 重名统计与友好名分配一律基于全量：否则禁用某家供应商后重名关系变化 →
  // 名字变化 → 客户端里存的名字失效，表现为 "model must use provider/model format"。
  const counts = new Map()
  for (const m of raw) {
    const base = (m.name && String(m.name).length) ? String(m.name) : m.id
    counts.set(base, (counts.get(base) || 0) + 1)
  }
  const stable = new Map()
  const taken = new Set()
  for (const m of raw) {
    const base = (m.name && String(m.name).length) ? String(m.name) : m.id
    const prov = providerOf(m)
    let friendly = counts.get(base) > 1 ? `${base} (${prov})` : base
    if (taken.has(friendly)) friendly = `${base} (${m.id})`
    while (taken.has(friendly)) friendly += ' '
    taken.add(friendly)
    stable.set(m.id, friendly)
  }
  // 反查表用全量建：客户端存着的老名字即使那家暂时被禁用也能反查到真实 id，
  // 再由禁用检查回 403，而不是不明不白报格式错。
  const map = new Map()
  for (const m of raw) map.set(stable.get(m.id) || m.id, m.id)
  const out = []
  const vis = new Set()
  for (const m of raw) {
    if (isOff(m)) continue
    vis.add(m.id)
    out.push({ ...m, id: stable.get(m.id) || m.id })
  }
  stableNames = stable
  f2r = map
  visibleIds = vis
  live.modelCount = out.length
  return { object: 'list', data: out }
}

// 模型由 start() 异步刷新；面板先到时等这次刷新完成
let refreshing = null
async function ensureModels(upPort) {
  if (allModelsRaw.length) return
  if (!refreshing) {
    refreshing = refreshModels(upPort).catch((e) => { live.error = '读上游模型失败：' + e.message }).finally(() => { refreshing = null })
  }
  await refreshing
}

function start() {
  if (starting) return starting
  const c = cfg()
  if (!c.enabled) { live.running = false; return Promise.resolve() }
  starting = new Promise((resolve) => {
    let attempts = 0
    const tryListen = (port) => {
      const s = http.createServer(handle)
      s.once('error', (e) => {
        attempts += 1
        if (e.code === 'EADDRINUSE' && attempts <= 8) {
          // 前几次原地等（引擎重载时旧实例还在放端口），之后顺延到下一个端口
          const next = attempts <= 3 ? port : port + 1
          setTimeout(() => { try { s.close() } catch {} ; tryListen(next) }, next === port ? 800 : 200)
          return
        }
        live.running = false
        live.error = e.code === 'EADDRINUSE' ? `端口 ${port} 被占用` : String(e.code || e.message)
        resolve()
      })
      s.listen(port, c.host || '127.0.0.1', () => {
        server = s
        live.running = true
        live.port = port
        live.error = ''
        live.startedAt = Date.now()
        // 端口被占时已顺延，把实际端口写回配置，下次启动直接用
        if (port !== c.port) writeJson(CONFIG_FILE, { ...c, port })
        // 先放开端口，模型在后台补；面板抢先读由 ensureModels 等待
        void ensureUpPort(c.upPort)
        resolve()
      })
    }
    tryListen(c.port)
  }).finally(() => { starting = null })
  return starting
}

// 宿主网关端口不一定是 8326：先试配置值，不通就在附近找能应答 /v1/models 的那个。
const UP_RANGE = [8320, 8340]
async function discoverUpPort(prefer) {
  try {
    if (await probeUp(prefer, 800)) return prefer
    const ports = []
    for (let p = UP_RANGE[0]; p <= UP_RANGE[1]; p += 1) if (p !== prefer && p !== cfg().port) ports.push(p)
    for (let i = 0; i < ports.length; i += 6) {
      const hit = await Promise.all(ports.slice(i, i + 6).map((p) => probeUp(p, 600).then((ok) => (ok ? p : 0))))
      const found = hit.find((p) => p > 0)
      if (found) return found
    }
  } catch {}
  return 0
}

let upChecking = null
function ensureUpPort(prefer) {
  if (upChecking) return upChecking
  upChecking = discoverUpPort(prefer).then((p) => {
    if (p && p !== cfg().upPort) {
      const c = cfg()
      writeJson(CONFIG_FILE, { ...c, upPort: p })
      live.upPort = p
    } else if (p) live.upPort = p
  }).catch(() => {}).finally(() => { upChecking = null })
  return upChecking
}

function stop() {
  if (server) { try { server.close() } catch {} ; server = null }
  live.running = false
  return Promise.resolve()
}

function send(res, code, obj) {
  const body = Buffer.from(JSON.stringify(obj))
  res.writeHead(code, { ...CORS, 'content-type': 'application/json', 'content-length': body.length })
  res.end(body)
}

async function handle(req, res) {
  const c = cfg()
  const key = readKey()
  const u = new URL(req.url || '/', 'http://127.0.0.1')
  const p = u.pathname
  if (req.method === 'OPTIONS') { res.writeHead(204, CORS); res.end(); return }
  const ra = peerIp(req)
  const isLoop = isLoopIp(ra)
  // 客户端白名单：非空时只放行列出的地址（回环永远放行，本机 Mika 不受影响）
  if (c.allowIps.length && !isLoop && !c.allowIps.includes(ra)) {
    return send(res, 403, { error: { message: 'This client IP is not allowed', type: 'permission_error', code: 'ip_not_allowed' } })
  }

  // 鉴权：设备令牌在任何来源都认；网关 key 只认回环来源（平板走不了这条路）
  const authz = String(req.headers.authorization || '')
  const bearer = authz.startsWith('Bearer ') ? authz.slice(7).trim() : ''
  const dev = findDeviceByToken(bearer)
  if (!dev && !(isLoop && (!key || bearer === key))) {
    const wait = rateLimited('auth:' + ra, 20, 5 * 60_000)
    if (wait) return send(res, 429, { error: { message: 'Too many failed attempts', type: 'rate_limit_error', code: 'rate_limited', retryAfterMs: wait } })
    return send(res, 401, { error: { message: key ? 'Missing or invalid token' : 'Loopback access only', type: 'authentication_error', code: 'invalid_token' } })
  }
  try {
    if (p === '/__status' && req.method === 'GET') {
      return send(res, 200, {
        pid: process.pid,
        uptimeSec: Math.floor((Date.now() - live.startedAt) / 1000),
        modelCount: live.modelCount,
        requestCount: live.requests,
        chatCount: live.chats,
        lastRequestAt: live.lastAt,
        lastModel: live.lastModel,
      })
    }
    if (p === '/__filter' && req.method === 'GET') {
      await ensureModels(c.upPort)
      const prov = u.searchParams.get('provider')
      if (prov) {
        const models = allModelsRaw.filter((m) => providerOf(m) === prov)
          .map((m) => ({ id: m.id, name: f2rKeyOf(m) }))
        return send(res, 200, { ok: true, provider: prov, models })
      }
      const f = readFilter()
      const isOff = (m) => f.disabledProviders.includes(providerOf(m)) || f.disabledModels.includes(m.id)
      const g = {}
      for (const m of allModelsRaw) {
        const k = providerOf(m) || '(none)'
        g[k] = g[k] || { id: k, total: 0, active: 0 }
        g[k].total += 1
        if (!isOff(m)) g[k].active += 1
      }
      const providers = Object.values(g)
        .map((x) => ({ ...x, name: displayNames[x.id] || x.id }))
        .sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'))
      return send(res, 200, { ok: true, disabledProviders: f.disabledProviders, disabledModels: f.disabledModels, providers })
    }
    if (p === '/__filter' && req.method === 'POST') {
      const j = JSON.parse((await readAll(req)).toString('utf8'))
      const f = readFilter()
      if (Array.isArray(j.disabledProviders)) f.disabledProviders = j.disabledProviders.map(String)
      if (Array.isArray(j.disabledModels)) f.disabledModels = j.disabledModels.map(String)
      writeFilter(f)
      await refreshModels(c.upPort)
      return send(res, 200, { ok: true, ...f, modelCount: live.modelCount })
    }
    if (p === '/v1/models' && req.method === 'GET') {
      return send(res, 200, await refreshModels(c.upPort))
    }
    if ((p === '/v1/chat/completions' || p === '/v1/responses') && req.method === 'POST') {
      let json
      try { json = JSON.parse((await readAll(req)).toString('utf8')) } catch { return send(res, 400, { error: { message: 'invalid json' } }) }
      if (typeof json.model === 'string') {
        live.lastModel = json.model
        let real = f2r.has(json.model) ? f2r.get(json.model) : json.model
        const f = readFilter()
        const hit = allModelsRaw.find((m) => m.id === real)
        if (hit && (f.disabledProviders.includes(providerOf(hit)) || f.disabledModels.includes(hit.id))) {
          return send(res, 403, { error: { message: '该模型已在 Mika 插件里被禁用', type: 'invalid_request_error', code: 'model_disabled' } })
        }
        json.model = real
        if (!visibleIds.has(real)) {
          try { await refreshModels(c.upPort) } catch {}
          if (f2r.has(real)) json.model = f2r.get(real)
        }
      }
      // 新客户端用 developer 角色发 system 指令，部分上游只认 system：转发前降级。
      if (Array.isArray(json.messages)) {
        for (const m of json.messages) {
          if (m && m.role === 'developer') m.role = 'system'
        }
      }
      // Agnes 上游 max_tokens 上限 65536，超出会 400：只对 agnes 夹值。
      if (/agnes/i.test(String(json.model || ''))) {
        for (const k of ['max_tokens', 'max_completion_tokens']) {
          if (typeof json[k] === 'number' && json[k] > 65536) json[k] = 65536
        }
      }
      live.chats += 1
      live.requests += 1
      live.lastAt = Date.now()
      const reqBuf = Buffer.from(JSON.stringify(json))
      let up = await upstream('POST', p, reqBuf, c.upPort)
      // qoder 偶发 RESOURCE_LIMIT 限流：等几秒重试 2 次，仍失败才把错误透传。
      const isQoder = /^qoder/i.test(String(json.model || ''))
      let retry = 0
      while (isQoder && up.statusCode >= 400 && retry < 2) {
        const errBuf = await readAll(up)
        if (!/RESOURCE_LIMIT|upstream transient|isQueued/i.test(errBuf.toString('utf8'))) {
          const eh = { ...CORS }
          for (const k of ['content-type', 'cache-control']) if (up.headers[k]) eh[k] = up.headers[k]
          res.writeHead(up.statusCode || 200, eh)
          res.end(errBuf)
          return
        }
        retry++
        await new Promise((r) => setTimeout(r, 6000 * retry))
        up = await upstream('POST', p, reqBuf, c.upPort)
      }
      const headers = { ...CORS }
      for (const k of ['content-type', 'cache-control']) if (up.headers[k]) headers[k] = up.headers[k]
      res.writeHead(up.statusCode || 200, headers)
      up.pipe(res)
      return
    }
    const body = (req.method === 'POST' || req.method === 'PUT') ? await readAll(req) : null
    const up = await upstream(req.method, req.url || '/', body, c.upPort)
    const headers = { ...CORS }
    if (up.headers['content-type']) headers['content-type'] = up.headers['content-type']
    res.writeHead(up.statusCode || 200, headers)
    up.pipe(res)
  } catch (e) {
    if (!res.headersSent) send(res, 502, { error: { message: String((e && e.message) || e), type: 'server_error', code: 'proxy_error' } })
    else res.end()
  }
}

// ---- 面板用的辅助 ----
function probeUp(upPort, ms) {
  return new Promise((resolve) => {
    const key = readKey()
    const req = http.request({
      host: '127.0.0.1', port: upPort, path: '/v1/models', method: 'GET',
      headers: key ? { authorization: `Bearer ${key}` } : {}, timeout: ms || 3000,
    }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode === 200)) })
    req.on('error', () => resolve(false))
    req.on('timeout', () => { req.destroy(); resolve(false) })
    req.end()
  })
}
const ago = (ts) => {
  if (!ts) return '暂无'
  const s = Math.max(0, Math.floor((Date.now() - ts) / 1000))
  if (s < 60) return `${s} 秒前`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m} 分钟前`
  const h = Math.floor(m / 60)
  return h < 24 ? `${h} 小时前` : `${Math.floor(h / 24)} 天前`
}
const upTime = (sec) => {
  if (!sec) return '—'
  if (sec < 60) return `${sec} 秒`
  const m = Math.floor(sec / 60)
  if (m < 60) return `${m} 分 ${sec % 60} 秒`
  const h = Math.floor(m / 60)
  return `${h} 小时 ${m % 60} 分`
}

// 列表项点按回调的 id：args 位置随 App 版本不同
function argId(event) {
  if (!event) return ''
  const v = event.value !== undefined ? event.value : event.args
  if (typeof v === 'string') return v
  if (v && typeof v === 'object') {
    if (typeof v.id === 'string') return v.id
    if (typeof v.value === 'string') return v.value
    if (v.args && typeof v.args === 'object' && typeof v.args.id === 'string') return v.args.id
  }
  if (event.args && typeof event.args === 'object' && typeof event.args.id === 'string') return event.args.id
  return ''
}

// 分页与细调状态（模块级，供 view/data/actions 共享）
let detailProvider = ''
let modelPage = 0
const PAGE_SIZE = 40
let providerCache = []

const MK_STATE_DIR = path.join(HOME, 'dsh-go', 'mika-remote')
const MK_CONFIG_FILE = path.join(MK_STATE_DIR, 'config.json')
const MK_TOKEN_FILE = path.join(MK_STATE_DIR, 'token')
// 老位置：早期手工脚本用的令牌文件，装插件后自动接过来
const MK_LEGACY_TOKEN_FILE = path.join(HOME, 'dsh-go', 'mika-mcp-token')

const MK_DEFAULT_CFG = { host: '127.0.0.1', port: 8765, path: '/mcp', pollMs: 4000, maxWaitSec: 600 }
const mkReadCfg = () => {
  try { return { ...MK_DEFAULT_CFG, ...JSON.parse(fs.readFileSync(MK_CONFIG_FILE, 'utf8')) } }
  catch { return { ...MK_DEFAULT_CFG } }
}
const mkWriteCfg = (c) => {
  try { fs.mkdirSync(MK_STATE_DIR, { recursive: true }); fs.writeFileSync(MK_CONFIG_FILE, JSON.stringify(c)) } catch {}
}
if (!fs.existsSync(MK_CONFIG_FILE)) mkWriteCfg({ ...MK_DEFAULT_CFG })

function mkReadToken() {
  if (process.env.MIKA_MCP_TOKEN) return String(process.env.MIKA_MCP_TOKEN).trim()
  for (const f of [MK_TOKEN_FILE, MK_LEGACY_TOKEN_FILE]) {
    try {
      const t = fs.readFileSync(f, 'utf8').split('\n').map((x) => x.trim()).filter(Boolean)[0]
      if (t) return t
    } catch {}
  }
  return ''
}
// textField 回传值形态不固定（string / {value} / {text} / 多层包裹），统一取字符串。
function eventText(event) {
  const v = event?.value
  if (typeof v === 'string') return v
  if (typeof v === 'number' || typeof v === 'boolean') return String(v)
  if (v !== null && typeof v === 'object') {
    const inner = v.value ?? v.text ?? v.input ?? v.newValue ?? v.fieldValue
    if (typeof inner === 'string' || typeof inner === 'number' || typeof inner === 'boolean') return String(inner)
    if (inner !== null && typeof inner === 'object' && inner.value !== undefined) return String(inner.value)
  }
  if (typeof event?.text === 'string') return event.text
  return ''
}

/** 只露末 4 位；完整令牌永远不进视图。 */
function mkTokenHint() {
  const t = mkReadToken()
  if (!t) return '没配置'
  return `已配置 ····${t.slice(-4)}`
}

function mkSaveToken(t) {
  try { fs.mkdirSync(MK_STATE_DIR, { recursive: true }); fs.writeFileSync(MK_TOKEN_FILE, t.trim() + '\n', { mode: 0o600 }); return true } catch { return false }
}

// ── MCP over HTTP（streamable-http）──────────────────────────────
let rpcSeq = 0
let sessionId = ''
let initialized = false

function rpcOnce(method, params, timeoutMs) {
  const c = mkReadCfg()
  const token = mkReadToken()
  const body = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: ++rpcSeq, method, params: params || {} }))
  const headers = {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'content-length': body.length,
  }
  if (token) headers.authorization = `Bearer ${token}`
  if (sessionId) headers['mcp-session-id'] = sessionId
  return new Promise((resolve, reject) => {
    const req = http.request({ host: c.host, port: c.port, path: c.path, method: 'POST', headers, timeout: timeoutMs || 60000 }, (res) => {
      const sid = res.headers['mcp-session-id']
      if (sid) sessionId = String(sid)
      const cs = []
      res.on('data', (x) => cs.push(x))
      res.on('end', () => {
        const text = Buffer.concat(cs).toString('utf8').trim()
        if (res.statusCode === 401) return reject(new Error('令牌不对：Mika → 设置 → 高级 → 连接电脑 → 高级设置，复制访问令牌后点面板里的「从剪贴板导入令牌」'))
        if (res.statusCode === 429) return reject(new Error('Mika 限流了（失败尝试过多），等半分钟再试'))
        const payload = /^(event|data):/.test(text)
          ? text.split('\n').filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trim()).join('')
          : text
        let json
        try { json = JSON.parse(payload) } catch { return reject(new Error(`Mika 返回的不是 JSON（HTTP ${res.statusCode}）：${text.slice(0, 160)}`)) }
        if (json.error) return reject(new Error(`${json.error.message || 'Mika 报错'}（${json.error.code}）`))
        resolve(json.result)
      })
    })
    req.on('error', (e) => {
      reject(new Error(`连不上 Mika 的 ${c.port} 端口（${e.code || e.message}）：Mika 要在前台运行，并在 设置 → 高级 → 连接电脑 里打开`))
    })
    req.on('timeout', () => { req.destroy(); reject(new Error('Mika 响应超时')) })
    req.end(body)
  })
}

async function ensureInit() {
  if (initialized) return
  await rpcOnce('initialize', {
    protocolVersion: '2025-11-25',
    capabilities: {},
    clientInfo: { name: 'dsh-go-mika-remote', version: '1.0.0' },
  }, 15000)
  // 通知类消息没有 id、也没有返回；失败不影响后续调用
  try {
    const c = mkReadCfg()
    const token = mkReadToken()
    await new Promise((resolve) => {
      const body = Buffer.from(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }))
      const headers = { 'content-type': 'application/json', 'content-length': body.length }
      if (token) headers.authorization = `Bearer ${token}`
      if (sessionId) headers['mcp-session-id'] = sessionId
      const req = http.request({ host: c.host, port: c.port, path: c.path, method: 'POST', headers, timeout: 5000 }, (res) => { res.resume(); res.on('end', resolve) })
      req.on('error', resolve); req.on('timeout', () => { req.destroy(); resolve() })
      req.end(body)
    })
  } catch {}
  initialized = true
}

async function rpc(method, params, timeoutMs) {
  await ensureInit()
  return rpcOnce(method, params, timeoutMs)
}

async function callTool(tool, args, timeoutMs) {
  const r = await rpc('tools/call', { name: tool, arguments: args || {} }, timeoutMs)
  if (r && r.isError) {
    const msg = (r.content || []).map((x) => x.text).filter(Boolean).join('\n')
    throw new Error(msg || `Mika 的 ${tool} 返回错误`)
  }
  if (r && r.structuredContent) return r.structuredContent
  const text = (r && (r.content || [])).map((x) => x.text).filter(Boolean).join('\n')
  try { return JSON.parse(text) } catch { return { text } }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

// 派任务并轮询到结束（Mika 单次 wait 上限 50 秒，这里自己循环）
async function runTask(goal, conversation, signal) {
  const c = mkReadCfg()
  const started = await callTool('mika_run_task', { goal, request_id: randomUUID(), ...(conversation ? { conversation } : {}) }, 60000)
  const id = started.task_id
  const deadline = Date.now() + Math.max(30, Number(c.maxWaitSec) || 600) * 1000
  const notes = []
  let lastNote = ''
  while (Date.now() < deadline) {
    if (signal && signal.aborted) return { task_id: id, status: 'cancelled', note: '调用被取消', notes }
    await sleep(Math.max(1000, Number(c.pollMs) || 4000))
    let st
    try { st = await callTool('mika_task_status', { task_id: id }, 30000) } catch (e) {
      notes.push('轮询出错：' + e.message)
      continue
    }
    if (st.note && st.note !== lastNote) { lastNote = st.note; notes.push(st.note) }
    if (st.status === 'done' || st.status === 'failed' || st.status === 'cancelled' || st.status === 'waiting_for_answer') {
      return { ...st, notes }
    }
  }
  return { task_id: id, status: 'timeout', note: '等太久还没结束，可以再查一次状态', notes }
}

// ── 面板运行期状态 ─────────────────────────────────────────
const mkLive = { ok: false, checkedAt: 0, error: '', server: '', version: '', tools: 0 }
let pendingToken = ''   // 面板里刚粘进来、还没点保存的令牌
let pendingAddr = ''    // 同上，直连地址

async function probe() {
  try {
    const r = await rpcOnce('initialize', {
      protocolVersion: '2025-11-25', capabilities: {},
      clientInfo: { name: 'dsh-go-mika-remote', version: '1.0.0' },
    }, 8000)
    initialized = true
    mkLive.ok = true
    mkLive.error = ''
    mkLive.server = (r && r.serverInfo && (r.serverInfo.title || r.serverInfo.name)) || 'Mika'
    mkLive.version = (r && r.serverInfo && r.serverInfo.version) || ''
    try {
      const t = await rpcOnce('tools/list', {}, 8000)
      mkLive.tools = (t && t.tools || []).length
    } catch {}
  } catch (e) {
    mkLive.ok = false
    mkLive.error = e.message
    mkLive.server = ''
    mkLive.tools = 0
  }
  mkLive.checkedAt = Date.now()
  return mkLive
}

const registerTools = (scope) => {
    const defs = [
      {
        name: 'mika_ask',
        description:
          'Hand a goal to Mika, the AI assistant running on this Android phone, and wait for its answer. ' +
          'Use it to make Mika operate the phone (apps, web, files) or answer something that needs Mika\'s own view. ' +
          'Pass "conversation" to continue an earlier exchange instead of starting a new one. ' +
          'Returns the final answer, or the question Mika is waiting on when it needs a decision.',
        parameters: {
          type: 'object',
          properties: {
            goal: { type: 'string', description: 'What Mika should do, in plain language.' },
            conversation: { type: 'string', description: 'Optional conversation id from a previous mika_ask result, to keep context.' },
          },
          required: ['goal'],
        },
        output: {
          schema: {
            type: 'object',
            properties: {
              text: { type: 'string' },
              status: { type: 'string' },
              task_id: { type: 'string' },
              conversation: { type: 'string' },
            },
            required: ['text'],
          },
          render: (_a, v) => [{ type: 'text', text: typeof v?.text === 'string' ? v.text : String(v) }],
        },
        timeoutMs: 660000,
        isConcurrencySafe: () => false,
        async execute(args, exec) {
          const st = await runTask(String(args?.goal || ''), args?.conversation, exec?.signal)
          if (st.status === 'done') {
            return { text: st.answer || '（Mika 完成了，但没有文字回复）', status: st.status, task_id: st.task_id || '', conversation: st.conversation || '' }
          }
          if (st.status === 'waiting_for_answer') {
            return {
              text: `Mika 在等你回答：${st.question || st.note || '（没写问题）'}\n任务 ${st.task_id}，用 mika_task 的 answer 操作回复。`,
              status: st.status, task_id: st.task_id || '', conversation: st.conversation || '',
            }
          }
          const tail = (st.notes || []).slice(-4).join(' / ')
          return {
            text: `没走完（${st.status}）：${st.reason || st.note || '无说明'}${tail ? '\n过程：' + tail : ''}`,
            status: st.status || 'unknown', task_id: st.task_id || '', conversation: st.conversation || '',
          }
        },
      },
      {
        name: 'mika_task',
        description:
          'Inspect or steer a Mika task: status (default), wait, answer a pending question, steer with extra instructions, cancel, or list recent tasks. ' +
          'Use it after mika_ask returns waiting_for_answer or timeout.',
        parameters: {
          type: 'object',
          properties: {
            action: { type: 'string', enum: ['status', 'wait', 'answer', 'steer', 'cancel', 'list'], description: 'What to do.' },
            task_id: { type: 'string', description: 'Task id from mika_ask (not needed for list).' },
            text: { type: 'string', description: 'Answer or extra instruction for action=answer / steer.' },
            timeout_s: { type: 'number', description: 'For action=wait, 1..50 seconds.' },
          },
          required: ['action'],
        },
        output: {
          schema: {
            type: 'object',
            properties: { text: { type: 'string' }, status: { type: 'string' } },
            required: ['text'],
          },
          render: (_a, v) => [{ type: 'text', text: typeof v?.text === 'string' ? v.text : String(v) }],
        },
        timeoutMs: 120000,
        isConcurrencySafe: () => true,
        async execute(args) {
          const a = String(args?.action || 'status')
          const id = String(args?.task_id || '')
          if (a === 'list') {
            const r = await callTool('mika_list_tasks', {}, 30000)
            const list = Array.isArray(r.tasks) ? r.tasks : (Array.isArray(r.items) ? r.items : [])
            const lines = list.slice(0, 10).map((t) => `· ${t.task_id} ${t.status}${t.goal ? ' — ' + String(t.goal).slice(0, 60) : ''}`)
            return { text: lines.length ? `最近 ${lines.length} 个任务：\n${lines.join('\n')}` : 'Mika 那边没有记录到任务', status: 'listed' }
          }
          if (!id) return { text: '要带 task_id', status: 'error' }
          if (a === 'wait') {
            const r = await callTool('mika_wait_task', { task_id: id, timeout_s: Math.min(50, Math.max(1, Number(args?.timeout_s) || 30)) }, 90000)
            return { text: `状态 ${r.status || '?'}${r.note ? ' · ' + r.note : ''}${r.answer ? '\n答案：' + r.answer : ''}${r.question ? '\n在问：' + r.question : ''}`, status: r.status || '?' }
          }
          if (a === 'answer') {
            await callTool('mika_answer', { task_id: id, text: String(args?.text || '') }, 60000)
            return { text: '已把回答发给 Mika。', status: 'answered' }
          }
          if (a === 'steer') {
            await callTool('mika_steer_task', { task_id: id, text: String(args?.text || '') }, 60000)
            return { text: '已追加指令（排队执行，不保证一定采纳）。', status: 'steered' }
          }
          if (a === 'cancel') {
            await callTool('mika_cancel_task', { task_id: id }, 60000)
            return { text: '已让 Mika 取消这个任务。', status: 'cancelled' }
          }
          const r = await callTool('mika_task_status', { task_id: id }, 30000)
          const bits = [`状态 ${r.status || '?'}`]
          if (r.note) bits.push('进度：' + r.note)
          if (r.question) bits.push('在问：' + r.question)
          if (r.answer) bits.push('答案：' + r.answer)
          if (r.reason) bits.push('原因：' + String(r.reason).slice(0, 300))
          return { text: bits.join('\n'), status: r.status || '?' }
        },
      },
      {
        name: 'mika_phone',
        description:
          'Read this phone through Mika: screen/lock state, or current cellular call state. ' +
          'Read-only — it never unlocks the device or places a call by itself.',
        parameters: {
          type: 'object',
          properties: {
            what: { type: 'string', enum: ['device', 'call'], description: 'device = screen and lock state; call = cellular call state.' },
          },
        },
        output: {
          schema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] },
          render: (_a, v) => [{ type: 'text', text: typeof v?.text === 'string' ? v.text : String(v) }],
        },
        timeoutMs: 60000,
        isConcurrencySafe: () => true,
        async execute(args) {
          const what = String(args?.what || 'device')
          const r = what === 'call' ? await callTool('mika_call_state', {}, 30000) : await callTool('mika_device_state', {}, 30000)
          const keep = ['screen_on', 'locked', 'awake', 'state', 'battery', 'remote_unlock_enabled', 'calling', 'call_id', 'number', 'sims', 'ai_call']
          const picked = {}
          for (const k of keep) if (r && r[k] !== undefined) picked[k] = r[k]
          const text = Object.keys(picked).length ? JSON.stringify(picked, null, 1) : JSON.stringify(r, null, 1).slice(0, 1200)
          return { text }
        },
      },
    ]
    for (const d of defs) {
      try { scope.tools.register(d) } catch (e) { console.error('[mika-remote] 注册工具 ' + d.name + ' 失败：' + e.message) }
    }
}

export function apply(ctx) {
  // 引擎卸载 / 重载时释放端口；effect 的 body 只注册释放动作，不立即执行
  if (typeof ctx.effect === 'function') ctx.effect(() => () => { void stop() })
  void start()

  if (typeof ctx.inject !== 'function') {
    if (ctx.tools && typeof ctx.tools.register === 'function') registerTools(ctx)
  } else {
    ctx.inject(['tools'], (scope) => registerTools(scope))
  }

  ctx.inject(['dshGo'], (ctx) => {
    ctx.dshGo.on('mikaOpen', () => ({ open: 'panel:mika' }))

    // ── 一个面板，三个页签 ────────────────────────────────────
    ctx.dshGo.panel('mika', {
      view: () => ({
        v: 2,
        type: 'stack',
        title: 'Mika 连接',
        children: [
          {
            type: 'tabs',
            items: [
              {
                label: '模型接入',
                children: [
                  { type: 'text', text: '把宿主已接好的模型，以 OpenAI 兼容地址共享出去：Mika、平板、电脑等任意客户端都能用。改动只影响外部客户端，宿主不动。', style: { size: 'caption' }, tone: 'muted' },
                  { type: 'divider' },
                  { type: 'text', text: '运行状态', style: { size: 'subtitle' } },
                  { type: 'keyValue', items: [
                    { label: '代理', value: { $: 'data.gw.state' }, tone: { $: 'data.gw.stateTone' } },
                    { label: '给 Mika 的模型', value: { $: 'data.gw.models' } },
                    { label: '运行时长', value: { $: 'data.gw.uptime' } },
                    { label: '最近请求', value: { $: 'data.gw.lastAt' } },
                    { label: '最近用的模型', value: { $: 'data.gw.lastModel' } },
                    { label: '累计请求', value: { $: 'data.gw.requests' } },
                    { label: '宿主网关', value: { $: 'data.gw.up' }, tone: { $: 'data.gw.upTone' } },
                    { label: '监听地址', value: { $: 'data.gw.listen' } },
                  ] },
                  { type: 'divider' },
                  { type: 'text', text: '控制', style: { size: 'subtitle' } },
                  { type: 'toggle', label: '代理开关', bind: 'data.gw.on', value: { $: 'data.gw.on' }, onChange: 'setOn' },
                  { type: 'textField', label: '宿主网关端口', bind: 'data.gw.upPortInput', value: { $: 'data.gw.upPortInput' }, onChange: 'upPortTyped', placeholder: '8326' },
                  { type: 'toggle', label: '局域网访问', bind: 'data.gw.lan', value: { $: 'data.gw.lan' }, onChange: 'setLan' },
                  { type: 'textField', label: '本机局域网 IP（自动检测不准就手填）', bind: 'data.gw.lanHost', value: { $: 'data.gw.lanHost' }, onChange: 'lanHostTyped', placeholder: '例如 192.168.1.23' },
                  { type: 'textField', label: '只允许这些客户端 IP（逗号分隔，留空=同网段都行）', bind: 'data.gw.allowIps', value: { $: 'data.gw.allowIps' }, onChange: 'allowIpsTyped', placeholder: '例如 192.168.1.50' },
                  { type: 'divider' },
                  { type: 'text', text: '设备授权（令牌）', style: { size: 'subtitle' } },
                  { type: 'text', text: '同网段的其它设备（Mika、平板、电脑）用下面生成的令牌；本机仍用网关 key。令牌只存哈希，撤销即失效。', style: { size: 'caption' }, tone: 'muted' },
                  { type: 'keyValue', items: [
                    { label: '已授权设备', value: { $: 'data.gw.devCount' } },
                    { label: '刚生成的令牌', value: { $: 'data.gw.lastToken' } },
                  ] },
                  { type: 'text', text: { $: 'data.gw.lastTokenHint' }, style: { size: 'caption' }, tone: 'muted' },
                  { type: 'actions', items: [
                    { label: '生成令牌', action: 'mkToken', icon: 'add' },
                    { label: '复制上次令牌', action: 'copyLastTok', icon: 'copy' },
                    { label: '撤销全部设备', action: 'revokeAll', icon: 'delete' },
                  ] },
                  { type: 'list', items: { $: 'data.gw.devRows' } },
                  { type: 'actions', items: [
                    { label: '复制接入地址', action: 'copyUrl', icon: 'copy' },
                    { label: '复制局域网地址', action: 'copyLan', icon: 'copy' },
                    { label: '刷新模型', action: 'reload', icon: 'refresh' },
                  ] },
                  { type: 'divider' },
                  { type: 'text', text: '客户端：Mika 里「设置 → 模型 → 服务商 → 添加服务商 → 自定义 → OpenAI 兼容」；平板或电脑上填同一组地址与 API Key。', style: { size: 'caption' }, tone: 'muted' },
                  { type: 'text', text: '本机用网关 key；同网段其它设备用「生成令牌」得到的令牌。', style: { size: 'caption' }, tone: 'muted' },
                ],
              },
              {
                label: '供应商与模型',
                children: [
                  { type: 'text', text: { $: 'data.cat.summary' }, style: { size: 'caption' }, tone: 'muted' },
                  { type: 'collapsible', label: { $: 'data.cat.pFold' }, expanded: false, children: [
                    { type: 'text', text: '点一家＝接入 Mika，再点一次＝移除。', style: { size: 'caption' }, tone: 'muted' },
                    { type: 'list', items: { $: 'data.cat.pRows' } },
                  ] },
                  { type: 'text', text: { $: 'data.cat.cLabel' }, style: { size: 'subtitle' } },
                  { type: 'list', items: { $: 'data.cat.cRows' } },
                  { type: 'divider' },
                  { type: 'collapsible', label: { $: 'data.cat.mFold' }, expanded: false, children: [
                    { type: 'text', text: '点一次切换「给 Mika / 屏蔽」；换一家点上面「已接入」里的那行。', style: { size: 'caption' }, tone: 'muted' },
                    { type: 'text', text: { $: 'data.cat.mHint' }, style: { size: 'caption' }, tone: 'muted' },
                    { type: 'list', items: { $: 'data.cat.mRows' } },
                    { type: 'row', style: { align: 'center', columns: [1, 4, 1] }, children: [
                      { type: 'actions', items: [{ label: '‹', action: 'prev', style: 'plain' }] },
                      { type: 'text', text: { $: 'data.cat.page' }, style: { size: 'caption', align: 'center' }, tone: 'muted' },
                      { type: 'actions', items: [{ label: '›', action: 'next', style: 'plain' }] },
                    ] },
                  ] },
                  { type: 'divider' },
                  { type: 'actions', items: [{ label: '全部恢复', action: 'resetAll', icon: 'refresh', style: 'plain' }] },
                ],
              },
              {
                label: '直连',
                children: [
                  { type: 'text', text: '直连 Mika 的 MCP 服务，把任务直接派给 Mika。', style: { size: 'caption' }, tone: 'muted' },
                  { type: 'divider' },
                  { type: 'text', text: '连接状态', style: { size: 'subtitle' } },
                  { type: 'keyValue', items: [
                    { label: 'Mika', value: { $: 'data.rem.state' }, tone: { $: 'data.rem.stateTone' } },
                    { label: '服务端', value: { $: 'data.rem.server' } },
                    { label: '可用工具', value: { $: 'data.rem.tools' } },
                    { label: '令牌', value: { $: 'data.rem.token' }, tone: { $: 'data.rem.tokenTone' } },
                    { label: '填入规则', value: { $: 'data.rem.tokenRule' } },
                    { label: '地址', value: { $: 'data.rem.addr' } },
                    { label: '上次检查', value: { $: 'data.rem.checked' } },
                  ] },
                  { type: 'callout', text: { $: 'data.rem.hint' }, tone: { $: 'data.rem.hintTone' } },
                  { type: 'divider' },
                  { type: 'text', text: '服务地址', style: { size: 'subtitle' } },
                  { type: 'textField', label: 'host:port/路径（端口不是 8765 就改这里）', bind: 'data.rem.addrInput', value: { $: 'data.rem.addrInput' }, onChange: 'addrTyped', placeholder: '127.0.0.1:8765/mcp' },
                  { type: 'actions', items: [{ label: '保存地址', action: 'saveAddr', icon: 'save' }] },
                  { type: 'divider' },
                  { type: 'text', text: '访问令牌', style: { size: 'subtitle' } },
                  { type: 'textField', label: '粘贴新令牌（留空 = 不改）', bind: 'data.rem.tokenInput', value: { $: 'data.rem.tokenInput' }, onChange: 'tokenTyped', placeholder: '长按输入框 → 粘贴' },
                  { type: 'actions', items: [
                    { label: '保存令牌', action: 'saveTokenNow', icon: 'save' },
                    { label: '复制令牌', action: 'copyToken', icon: 'copy' },
                    { label: '清空令牌', action: 'clearToken', icon: 'delete' },
                    { label: '重新检测', action: 'recheck', icon: 'refresh' },
                  ] },
                  { type: 'divider' },
                  { type: 'text', text: '怎么开：Mika → 设置 → 高级 → 连接电脑 → 打开，勾上「Wi-Fi 和私有网络」，进高级设置复制访问令牌。', style: { size: 'caption' }, tone: 'muted' },
                  { type: 'text', text: '导入后的宿主工具：mika_ask、mika_task、mika_phone。', style: { size: 'caption' }, tone: 'muted' },
                ],
              },
            ],
          },
        ],
      }),
      data: (scope, emit) => {
        let stopped = false
        let lastSig = ''
        const merged = {}
        const flush = () => { if (!stopped) emit({ ...merged }) }

        // 三块各自定时刷新，写进同一份数据，每次推完整对象避免互相覆盖
        const pushGw = async () => {
          const emit = (o) => { merged.gw = o; flush() }
          if (stopped) return
          const c = cfg()
          const key = readKey()
          const up = await probeUp(c.upPort)
          const devs = activeDevices()
          emit({
            state: live.running ? `在线 · 端口 ${live.port}` : (c.enabled ? (live.error || '启动中…') : '已关闭'),
            stateTone: live.running ? 'good' : (c.enabled ? 'warn' : 'muted'),
            models: `${live.modelCount} 个`,
            uptime: upTime(live.running ? Math.floor((Date.now() - live.startedAt) / 1000) : 0),
            lastAt: ago(live.lastAt),
            lastModel: String(live.lastModel || '—').slice(0, 28),
            requests: `${live.requests} 次（对话 ${live.chats}）`,
            up: up ? `在线 · ${c.upPort}` : (key ? '连不上 · 检查宿主网关' : '缺网关 key'),
            upTone: up ? 'good' : 'bad',
            on: c.enabled,
            upPortInput: String(c.upPort),
            lan: (c.host || '127.0.0.1') === '0.0.0.0',
            listen: ((c.host || '127.0.0.1') === '0.0.0.0') ? '全部网卡 · 局域网可访问' : '仅本机 127.0.0.1',
            lanHost: c.lanHost || detectLanIp(),
            allowIps: c.allowIps.join(', '),
            devCount: `${devs.length} 台`,
            lastToken: lastTok.token && Date.now() - lastTok.at < 10 * 60_000 ? lastTok.token : '—',
            lastTokenHint: lastTok.token && Date.now() - lastTok.at < 10 * 60_000 ? `${lastTok.device} · 复制后填到客户端` : '点「生成令牌」直接得到一串可以填的 key',
            devRows: devs.length
              ? devs.map((d) => ({ title: d.name, subtitle: `最近使用 ${ago(d.lastUsedAt)}`, trailing: '撤销', icon: 'user', tone: 'muted', action: { id: 'revokeDevice', args: { id: d.id } } }))
              : [{ title: '还没有授权设备', subtitle: '点上面的「生成令牌」，得到一串直接能填的 key', icon: 'user', tone: 'muted' }],
          })
        }

        const pushCat = async (force) => {
          const emit = (o) => { merged.cat = o; flush() }
          if (stopped) return
          if (!live.running) {
            providerCache = []
            emit({ summary: '代理未运行，先回控制台打开代理', pFold: '供应商列表', pRows: [{ title: '代理未运行', tone: 'bad', icon: 'server' }], cLabel: '已接入', cRows: [], mRows: [], mHint: '—', mFold: '模型', page: '' })
            return
          }
          const c = cfg()
          const key = readKey()
          const get = (pth) => new Promise((resolve) => {
            const req = http.request({ host: '127.0.0.1', port: c.port, path: pth, method: 'GET', headers: key ? { authorization: `Bearer ${key}` } : {}, timeout: 3000 }, (res) => {
              let b = ''
              res.on('data', (x) => { b += x })
              res.on('end', () => { try { resolve(JSON.parse(b)) } catch { resolve(null) } })
            })
            req.on('error', () => resolve(null))
            req.on('timeout', () => { req.destroy(); resolve(null) })
            req.end()
          })
          const d = await get('/__filter')
          if (!d || !d.ok) {
            emit({ summary: '读不到供应商列表', pFold: '供应商列表', pRows: [{ title: '读取失败', tone: 'bad', icon: 'server' }], cLabel: '已接入', cRows: [], mRows: [], mHint: '—', mFold: '模型', page: '' })
            return
          }
          providerCache = d.providers || []
          const provs = providerCache
          const nameOf = (p) => (p && (p.name || p.id)) || ''
          const connected = provs.filter((p) => p.active > 0)
          let cur = detailProvider
          if (!cur || !provs.some((p) => p.id === cur)) cur = connected[0] ? connected[0].id : ''
          if (cur) detailProvider = cur

          const sig = JSON.stringify([provs.map((p) => [p.id, p.active, p.total]), cur, modelPage])
          if (!force && sig === lastSig) return
          lastSig = sig

          const pRows = provs.map((p) => ({
            title: nameOf(p),
            subtitle: `${p.active}/${p.total} 个模型`,
            trailing: p.active > 0 ? '已接入' : '未接入',
            icon: 'server',
            tone: p.active > 0 ? 'good' : 'muted',
            action: { id: 'toggleProvider', args: { id: p.id } },
          }))
          let cRows = connected.map((p) => ({
            title: nameOf(p),
            subtitle: `${p.active}/${p.total} 个模型`,
            trailing: cur === p.id ? '当前 · 正在列它的模型' : '点这行调模型',
            icon: 'server',
            tone: cur === p.id ? 'good' : 'muted',
            action: { id: 'pickDetail', args: { id: p.id } },
          }))
          if (!cRows.length) cRows = [{ title: '还没有接入供应商', subtitle: '展开上面点一家', icon: 'server', tone: 'muted' }]

          let mRows = []
          let page = ''
          let mFold = '调整给 Mika 的模型'
          let mHint = '这家全部模型都给 Mika'
          if (cur) {
            const info = provs.find((p) => p.id === cur)
            const nm = nameOf(info || { id: cur })
            mHint = `${nm}：${info ? info.active : 0}/${info ? info.total : 0} 个模型给 Mika`
            const mr = await get('/__filter?provider=' + encodeURIComponent(cur))
            if (mr && mr.ok) {
              const ms = mr.models || []
              const pages = Math.max(1, Math.ceil(ms.length / PAGE_SIZE))
              if (modelPage >= pages) modelPage = 0
              mRows = ms.slice(modelPage * PAGE_SIZE, (modelPage + 1) * PAGE_SIZE).map((m) => {
                const on = !d.disabledProviders.includes(cur) && !(d.disabledModels || []).includes(m.id)
                return { title: m.name || m.id, subtitle: String(m.id).slice(0, 40), trailing: on ? '给 Mika' : '已屏蔽', icon: 'model', tone: on ? 'good' : 'muted', action: { id: 'toggleModel', args: { id: m.id } } }
              })
              page = `${modelPage + 1}/${pages} · 共 ${ms.length} 个`
              mFold = `${nm} 的模型 · ${modelPage + 1}/${pages} 页`
            }
          }
          emit({
            summary: `${connected.length}/${provs.length} 家已接入 · 共 ${live.modelCount} 个模型给 Mika`,
            pFold: `供应商列表 · 已接入 ${connected.length}/${provs.length} 家`,
            pRows, cLabel: `已接入 ${connected.length} 家`, cRows,
            mRows, mHint, mFold, page,
          })
        }

        const pushRem = async (force) => {
          const emit = (o) => { merged.rem = o; flush() }
          if (stopped) return
          if (force || Date.now() - mkLive.checkedAt > 20000) await probe()
          const c = mkReadCfg()
          const hasToken = !!mkReadToken()
          const a = Math.floor((Date.now() - mkLive.checkedAt) / 1000)
          emit({
            state: mkLive.ok ? '已连上' : '连不上',
            stateTone: mkLive.ok ? 'good' : 'bad',
            server: mkLive.ok ? `${mkLive.server}${mkLive.version ? ' ' + mkLive.version : ''}` : '—',
            tools: mkLive.ok ? `${mkLive.tools} 个` : '—',
            token: mkTokenHint(),
            tokenTone: hasToken ? 'good' : 'warn',
            tokenRule: hasToken ? '粘贴新令牌=覆盖旧的；留空不动' : '粘贴后点保存',
            addr: `${c.host}:${c.port}${c.path}`,
            addrInput: pendingAddr || `${c.host}:${c.port}${c.path}`,
            checked: a < 60 ? `${a} 秒前` : `${Math.floor(a / 60)} 分钟前`,
            hint: mkLive.ok ? '链路正常，可以让我派任务给 Mika 了。' : String(mkLive.error || '还没连上').slice(0, 90),
            hintTone: mkLive.ok ? 'good' : 'warn',
            tokenInput: pendingToken,
          })
        }

        void pushGw(); void pushCat(true); void pushRem(true)
        const tg = setInterval(() => { void pushGw() }, 4000)
        const tc = setInterval(() => { void pushCat(false) }, 4000)
        const tr = setInterval(() => { void pushRem(false) }, 8000)
        return () => { stopped = true; clearInterval(tg); clearInterval(tc); clearInterval(tr) }
      },
      actions: {
        setOn: async (scope, event) => {
          const c = cfg()
          // 拨动即翻转；config 是唯一真相源，不解析 event.value（各版本包裹方式不同）。
          const on = !c.enabled
          writeJson(CONFIG_FILE, { ...c, enabled: on })
          if (on) { await start() } else { await stop() }
          return { refresh: true, toast: on ? '代理已开启' : '代理已关闭' }
        },
        reload: async () => {
          try { await refreshModels(cfg().upPort) } catch {}
          return { refresh: true, toast: `已刷新 ${live.modelCount} 个模型` }
        },
        setLan: async () => {
          const c = cfg()
          const lan = (c.host || '127.0.0.1') !== '0.0.0.0'
          writeJson(CONFIG_FILE, { ...c, host: lan ? '0.0.0.0' : '127.0.0.1' })
          await stop(); await start()
          return { refresh: true, toast: lan ? '已允许局域网访问' : '只允许本机访问' }
        },
        lanHostTyped: (scope, event) => {
          const c = cfg()
          const v = String(eventText(event) || '').trim()
          writeJson(CONFIG_FILE, { ...c, lanHost: v })
          return {}
        },
        allowIpsTyped: (scope, event) => {
          const c = cfg()
          const list = String(eventText(event) || '').split(/[,\s]+/).map((x) => x.trim()).filter(Boolean)
          writeJson(CONFIG_FILE, { ...c, allowIps: list })
          return {}
        },
        upPortTyped: (scope, event) => {
          const n = Number(String(eventText(event) || '').trim())
          if (!Number.isInteger(n) || n < 1 || n > 65535) return { toast: '端口要写 1–65535 的数字' }
          const c = cfg()
          writeJson(CONFIG_FILE, { ...c, upPort: n })
          return { refresh: true, toast: `宿主网关端口已改为 ${n}` }
        },
        copyLan: () => {
          const c = cfg()
          const ip = c.lanHost || detectLanIp()
          if (!ip) return { toast: '没检测到局域网地址：先连 Wi-Fi，或在上面的格子手填 IP' }
          return { copy: `http://${ip}:${c.port}/v1`, toast: `已复制 http://${ip}:${c.port}/v1` }
        },
        mkToken: () => {
          const now = Date.now()
          const token = randomBytes(32).toString('base64url')
          const a = aRead()
          const name = `设备 ${a.devices.filter((d) => !d.revokedAt).length + 1}`
          a.devices.push({ id: randomUUID(), name, hash: sha256(token), createdAt: now, lastUsedAt: now, revokedAt: 0 })
          aWrite(a)
          lastTok = { token, at: now, device: name, id: a.devices[a.devices.length - 1].id }
          return { refresh: true, copy: token, toast: `${name} 的令牌已生成并复制，直接填到客户端` }
        },
        copyLastTok: () => {
          if (!lastTok.token) return { toast: '还没有生成过，先点「生成令牌」' }
          return { copy: lastTok.token, toast: '令牌已复制到剪贴板' }
        },
        revokeDevice: (scope, event) => {
          const id = argId(event)
          if (!id) return {}
          const a = aRead()
          const d = a.devices.find((x) => x.id === id)
          if (!d) return { toast: '没找到这台设备' }
          d.revokedAt = Date.now()
          aWrite(a)
          if (lastTok.id === id) lastTok = { token: '', at: 0, device: '', id: '' }
          return { refresh: true, toast: `已撤销 ${d.name}` }
        },
        revokeAll: () => {
          const now = Date.now()
          const a = aRead()
          let n = 0
          for (const d of a.devices) if (!d.revokedAt) { d.revokedAt = now; n += 1 }
          if (n) aWrite(a)
          lastTok = { token: '', at: 0, device: '', id: '' }
          return { refresh: true, toast: n ? `已撤销 ${n} 台设备` : '本来就没有授权设备' }
        },
        copyUrl: () => {
          const c = cfg()
          return { copy: `http://127.0.0.1:${c.port}/v1`, toast: '接入地址已复制' }
        },
        toggleProvider: async (scope, event) => {
          const id = argId(event)
          if (!id) return {}
          const f = readFilter()
          const dis = new Set(f.disabledProviders)
          const wasOn = !dis.has(id)
          if (wasOn) dis.add(id); else dis.delete(id)
          f.disabledProviders = [...dis]
          writeFilter(f)
          try { await refreshModels(cfg().upPort) } catch {}
          const nm = (providerCache.find((p) => p.id === id) || {}).name || id
          return { refresh: true, toast: wasOn ? `已移除 ${nm}` : `已接入 ${nm}` }
        },
        pickDetail: (scope, event) => {
          const id = argId(event)
          if (id) { detailProvider = id; modelPage = 0; return { refresh: true } }
          return {}
        },
        toggleModel: async (scope, event) => {
          const id = argId(event)
          if (!id) return {}
          const f = readFilter()
          const dis = new Set(f.disabledModels)
          const wasOn = !dis.has(id)
          if (wasOn) dis.add(id); else dis.delete(id)
          f.disabledModels = [...dis]
          writeFilter(f)
          try { await refreshModels(cfg().upPort) } catch {}
          return { refresh: true, toast: wasOn ? '已屏蔽这个模型' : '已放给 Mika' }
        },
        prev: () => { if (modelPage > 0) modelPage -= 1; return { refresh: true } },
        next: () => { modelPage += 1; return { refresh: true } },
        resetAll: async () => {
          writeFilter({ disabledProviders: [], disabledModels: [] })
          detailProvider = ''
          modelPage = 0
          try { await refreshModels(cfg().upPort) } catch {}
          return { refresh: true, toast: '已全部恢复' }
        },
        // 每次输入只记到 pendingToken，点「保存令牌」才落盘
        tokenTyped: (scope, event) => {
          pendingToken = eventText(event).trim()
          return {}
        },
        addrTyped: (scope, event) => {
          pendingAddr = String(eventText(event) || '').trim()
          return {}
        },
        saveAddr: () => {
          const raw = String(pendingAddr || '').trim().replace(/^https?:\/\//, '')
          const m = /^([A-Za-z0-9.\-]{1,64}):(\d{1,5})(\/?[^\s]*)$/.exec(raw)
          if (!m) return { toast: '写成 host:端口/路径，例如 127.0.0.1:8765/mcp' }
          const port = Number(m[2])
          if (port < 1 || port > 65535) return { toast: '端口要写 1–65535 的数字' }
          const pth = (m[3] || '/mcp').startsWith('/') ? m[3] : '/' + m[3]
          mkWriteCfg({ ...mkReadCfg(), host: m[1], port, path: pth || '/mcp' })
          pendingAddr = ''
          initialized = false
          sessionId = ''
          void probe()
          return { refresh: true, toast: `地址已保存：${m[1]}:${port}${pth}` }
        },
        saveTokenNow: () => {
          const t = String(pendingToken || '').trim()
          const had = !!mkReadToken()
          if (!t) {
            // 已经有令牌时留空 = 不改，别拦人
            return { toast: had ? '格子是空的，令牌没动（要替换就粘贴新的）' : '先在上面的格子里粘贴令牌' }
          }
          if (!/^[\w\-.]{8,200}$/.test(t)) return { toast: '这不像访问令牌，检查有没有多复制字符' }
          if (!mkSaveToken(t)) return { toast: '令牌写不进去，检查存储权限' }
          pendingToken = ''
          initialized = false
          sessionId = ''
          void probe()
          return { refresh: true, toast: had ? '令牌已覆盖' : '令牌已保存' }
        },
        // 面板读不到剪贴板，但可以用 copy 效果把已存令牌送回剪贴板。
        copyToken: () => {
          const t = mkReadToken()
          if (!t) return { toast: '还没存令牌，没有可复制的' }
          return { copy: t, toast: '令牌已复制到剪贴板' }
        },
        clearToken: () => {
          try { fs.rmSync(MK_TOKEN_FILE, { force: true }) } catch {}
          try { fs.rmSync(MK_LEGACY_TOKEN_FILE, { force: true }) } catch {}
          pendingToken = ''
          initialized = false
          sessionId = ''
          mkLive.ok = false
          return { refresh: true, toast: '令牌已清空' }
        },
        recheck: () => {
          initialized = false
          sessionId = ''
          void probe()
          return { toast: '正在重新检测', refresh: true }
        },
      },
    })
  })
}
