import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const PLUGIN_DIR = path.resolve(HERE, '..', 'dsh-ctf')

const { CredentialVault } = await import(`file:///${path.join(PLUGIN_DIR, 'lib', 'vault.js').replaceAll('\\', '/')}`)
const { CtfController } = await import(`file:///${path.join(PLUGIN_DIR, 'lib', 'controller.js').replaceAll('\\', '/')}`)
const { findPython } = await import(`file:///${path.join(PLUGIN_DIR, 'lib', 'export.js').replaceAll('\\', '/')}`)
const { extractCloudLinks, extractDirectAttachmentUrls, extractChallengeMetadata } = await import(`file:///${path.join(PLUGIN_DIR, 'lib', 'baidupan.js').replaceAll('\\', '/')}`)
const { ComputeNodeStore, discoverSshConfigHosts, localResourceTelemetry, readComputeConfig, writeComputeConfig } = await import(`file:///${path.join(PLUGIN_DIR, 'lib', 'compute.js').replaceAll('\\', '/')}`)
const { classifyAndRouteChallenge, validateFlagFormat } = await import(`file:///${path.join(PLUGIN_DIR, 'lib', 'router.js').replaceAll('\\', '/')}`)
const { detectPlatformFingerprint, classifySubmitResponse, renderUrlTemplate, inferDefaultContainerConfig, extractContainerStatus, isQuotaFullText, parseQuotaLimit, sanitizeAdapterConfig } = await import(`file:///${path.join(PLUGIN_DIR, 'lib', 'platform_adapter.js').replaceAll('\\', '/')}`)
const { submitFlagHttp } = await import(`file:///${path.join(PLUGIN_DIR, 'lib', 'platform_net.js').replaceAll('\\', '/')}`)
const { getNativeEngineInfo, runNativeJsonAsync } = await import(`file:///${path.join(PLUGIN_DIR, 'lib', 'native_core.js').replaceAll('\\', '/')}`)
const { safeGetService, classifyLlmFailure } = await import(`file:///${path.join(PLUGIN_DIR, 'lib', 'model_control.js').replaceAll('\\', '/')}`)
const { apply: applyPlugin, inject: pluginInject } = await import(`file:///${path.join(PLUGIN_DIR, 'index.js').replaceAll('\\', '/')}`)
const { EventEmitter } = await import('node:events')

// 1. Syntax-check every JS file in ctf-mode-plugin/
for (const rel of ['index.js', 'client.js', 'lib/vault.js', 'lib/platform_net.js', 'lib/platform_adapter.js', 'lib/native_core.js', 'lib/model_control.js', 'lib/baidupan.js', 'lib/compute.js', 'lib/router.js', 'lib/controller.js', 'lib/export.js', 'lib/util.js']) {
  execFileSync(process.execPath, ['--check', path.join(PLUGIN_DIR, rel)], { stdio: 'pipe' })
}

const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-vault-test-'))
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-ctf-root-'))
const origHome = process.env.DSH_HOME
process.env.DSH_HOME = tmpHome

const binPayload = Buffer.from('PK\x03\x04SYNTH_CTF_ZIP_BYTES_1234567890')
const cdnPayload = Buffer.from('CDN_BINARY_CONTENT_ABCDEF')
const binSha = crypto.createHash('sha256').update(binPayload).digest('hex')

let platformRequests = []
let cdnRequests = []
let submitPayloads = []

function listenServer(server) {
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server.address().port)))
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()))
}

const cdnServer = http.createServer((req, res) => {
  cdnRequests.push({
    url: req.url,
    auth: req.headers.authorization,
    cookie: req.headers.cookie,
  })
  res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': cdnPayload.length })
  res.end(cdnPayload)
})
const cdnPort = await listenServer(cdnServer)
const cdnOrigin = `http://127.0.0.1:${cdnPort}`

const platformServer = http.createServer((req, res) => {
  platformRequests.push({
    method: req.method,
    url: req.url,
    auth: req.headers.authorization,
    cookie: req.headers.cookie,
  })
  if (req.url === '/files/chall.bin') {
    res.writeHead(200, {
      'content-type': 'application/zip',
      'content-disposition': "attachment; filename*=UTF-8''real_chall.zip",
      'content-length': binPayload.length,
    })
    res.end(binPayload)
    return
  }
  if (req.url === '/files/login.zip') {
    const html = Buffer.from('<html><body>Please login</body></html>')
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-length': html.length })
    res.end(html)
    return
  }
  if (req.url === '/files/redirect-to-cdn') {
    res.writeHead(302, { location: `${cdnOrigin}/cdn/asset.bin` })
    res.end()
    return
  }
  if (req.method === 'POST' && req.url === '/api/v1/challenges/attempt') {
    let raw = ''
    req.on('data', (chunk) => { raw += chunk })
    req.on('end', () => {
      submitPayloads.push({ body: JSON.parse(raw), auth: req.headers.authorization, cookie: req.headers.cookie })
      const out = JSON.stringify({ success: true, data: { status: 'correct', message: 'Accepted' } })
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(out) })
      res.end(out)
    })
    return
  }
  res.writeHead(404)
  res.end('not found')
})
const platformPort = await listenServer(platformServer)
const platformOrigin = `http://127.0.0.1:${platformPort}`

try {
  // 2. CredentialVault AES-256-GCM encryption, masking, edit-preservation, tamper detection, remove, clear
  const vault = new CredentialVault(tmpHome)
  const saved = vault.upsert({
    name: 'TestPlatform',
    url: platformOrigin,
    authType: 'password_and_token',
    account: 'team_alpha',
    password: 'SYNTH_TEST_PASSWORD_9911',
    token: 'SYNTH_TEST_TOKEN_2288',
    cookie: 'session=SYNTH_COOKIE_7744',
    notes: 'demo entry',
  })

  const maskedJson = JSON.stringify(vault.listMasked())
  assert.equal(saved.hasPassword, true)
  assert.equal(saved.hasToken, true)
  assert.equal(saved.hasCookie, true)
  assert.equal(maskedJson.includes('SYNTH_TEST_PASSWORD_9911'), false)
  assert.equal(maskedJson.includes('SYNTH_TEST_TOKEN_2288'), false)
  assert.equal(maskedJson.includes('SYNTH_COOKIE_7744'), false)

  const diskText = fs.readFileSync(vault.vaultPath, 'utf8')
  assert.equal(diskText.includes('SYNTH_TEST_PASSWORD_9911'), false)
  assert.equal(diskText.includes('SYNTH_TEST_TOKEN_2288'), false)
  assert.equal(diskText.includes('SYNTH_COOKIE_7744'), false)

  vault.upsert({ id: saved.id, name: 'TestPlatformRenamed', notes: 'updated' })
  const dec = vault.getSecret(saved.id)
  assert.equal(dec.name, 'TestPlatformRenamed')
  assert.equal(dec.password, 'SYNTH_TEST_PASSWORD_9911')
  assert.equal(dec.token, 'SYNTH_TEST_TOKEN_2288')
  assert.equal(dec.cookie, 'session=SYNTH_COOKIE_7744')

  const envCopy = JSON.parse(diskText)
  const ctBuf = Buffer.from(envCopy.ciphertext, 'base64')
  ctBuf[0] ^= 0xff
  envCopy.ciphertext = ctBuf.toString('base64')
  assert.throws(() => vault.decryptSecretObject(envCopy))

  // 3. CtfController integration with mock agents
  const createdPresets = []
  const agents = new Map()
  const eventHooks = new Map()
  const mockCtx = {
    agents: {
      get: (id) => agents.get(id),
      list: () => [...agents.values()],
    },
    workspaceRegistry: {
      list: () => [],
      create: async (opts) => ({ id: `ws_${Math.random().toString(36).slice(2, 8)}`, path: opts.path, title: opts.title }),
      get: (id) => ({ id, path: tmpRoot }),
      archiveSession: async () => {},
    },
    sessionController: {
      create: async ({ sessionId, workspaceId, agentPreset }) => {
        createdPresets.push({ sessionId, workspaceId, agentPreset })
        const tools = new Map()
        const ag = {
          id: sessionId,
          status: 'idle',
          session: { id: sessionId },
          followup: () => {},
          whenIdle: () => new Promise(() => {}),
          ctx: {
            tools: {
              register: (def) => { tools.set(def.name, def); return () => tools.delete(def.name) },
              guard: () => () => {},
            },
          },
          _tools: tools,
        }
        agents.set(sessionId, ag)
        for (const fn of eventHooks.get('agent/created') ?? []) fn({ agent: ag })
        return { sessionId }
      },
      resolveAgent: async (id) => (agents.has(id) ? { agent: agents.get(id) } : undefined),
    },
    sessionTitle: { rename: async () => {} },
    approval: { setPolicy: () => {} },
  }

  const ctrl = new CtfController(mockCtx)
  await ctrl.init(tmpRoot)

  // Defaults: autoDownloadAttachments=true, autoSubmitFlag=false
  const initUi = ctrl.uiState()
  assert.equal(initUi.settings.autoDownloadAttachments, true)
  assert.equal(initUi.settings.autoSubmitFlag, false)

  await ctrl.startChallengeImport({ vaultId: saved.id, autoSubmit: false })
  const stateUi = ctrl.uiState()
  const stateUiStr = JSON.stringify(stateUi)
  assert.equal(stateUiStr.includes('SYNTH_TEST_PASSWORD_9911'), false)
  assert.equal(stateUiStr.includes('SYNTH_TEST_TOKEN_2288'), false)
  assert.equal(stateUiStr.includes('SYNTH_COOKIE_7744'), false)

  const encChallengePath = path.join(tmpRoot, '.ctf', 'secrets', 'challenges.enc.json')
  assert.equal(fs.existsSync(encChallengePath), true)
  assert.equal(fs.readFileSync(encChallengePath, 'utf8').includes('SYNTH_TEST_PASSWORD_9911'), false)
  assert.equal(fs.existsSync(path.join(tmpRoot, '.ctf', 'secrets', 'challenges.json')), false)
  assert.equal(createdPresets[0].agentPreset, 'guosai2026')

  // Role isolation checks
  const platSid = stateUi.ctfImport.sessionId
  const platAgent = agents.get(platSid)
  ctrl.attachRole(platAgent)
  assert.equal(platAgent._tools.has('ctf_platform_credentials'), true)
  assert.equal(platAgent._tools.has('ctf_download_attachment'), true)
  assert.equal(platAgent._tools.has('ctf_submit_flag_http'), true)

  const credObj = JSON.parse(await platAgent._tools.get('ctf_platform_credentials').execute({ scope: 'challenge' }))
  assert.equal(credObj.password, 'SYNTH_TEST_PASSWORD_9911')
  assert.equal(credObj.token, 'SYNTH_TEST_TOKEN_2288')
  assert.equal(credObj.cookie, 'session=SYNTH_COOKIE_7744')

  const solverSid = 'solver-test-001'
  ctrl.state.sessionRoles[solverSid] = { kind: 'challenge-solver', challengeId: 'ch_test', root: tmpRoot }
  const solverTools = new Map()
  const solverAgent = {
    id: solverSid,
    ctx: { tools: { register: (def) => { solverTools.set(def.name, def); return () => {} }, guard: () => () => {} } },
  }
  ctrl.attachRole(solverAgent)
  assert.equal(solverTools.has('ctf_platform_credentials'), false)
  assert.equal(solverTools.has('ctf_download_attachment'), false)
  assert.equal(solverTools.has('ctf_submit_flag_http'), false)
  assert.equal(solverTools.has('ctf_report_flag'), true)

  // Prompt checks
  const promptTxt = ctrl.buildChallengePlatformPrompt(ctrl.state.ctfImport)
  assert.equal(promptTxt.includes('SYNTH_TEST_PASSWORD_9911'), false)
  assert.equal(promptTxt.includes('ctf_platform_credentials'), true)
  assert.equal(promptTxt.includes('ctf_download_attachment'), true)

  const chPrompt = ctrl.buildChallengePrompt({
    category: 'Misc', title: 'Water', absDir: path.join(tmpRoot, 'CTF', 'Misc', 'Water'),
    needsRemote: false, hasAttachments: true,
  })
  assert.equal(chPrompt.includes('mcp__vanguard_ctf__'), true)
  assert.equal(chPrompt.includes('NOTES.md'), true)
  assert.equal(chPrompt.includes('client.py'), true)

  // 4. Test ctf_download_attachment: same-origin auth + RFC5987 filename + HTML warning + cross-origin redirect auth stripping + relative path
  const dl1 = JSON.parse(await platAgent._tools.get('ctf_download_attachment').execute({
    url: '/files/chall.bin',
    subdir: 'p1',
  }))
  assert.equal(dl1.file, 'real_chall.zip')
  assert.equal(dl1.sha256, binSha)
  assert.equal(dl1.warning, null)
  const req1 = platformRequests.find(r => r.url === '/files/chall.bin')
  assert.equal(req1.auth, 'Token SYNTH_TEST_TOKEN_2288')
  assert.equal(req1.cookie, 'session=SYNTH_COOKIE_7744')

  const dlWarn = JSON.parse(await platAgent._tools.get('ctf_download_attachment').execute({
    url: `${platformOrigin}/files/login.zip`,
    subdir: 'p1',
  }))
  assert.equal(typeof dlWarn.warning, 'string')
  assert.equal(dlWarn.warning.includes('text/html'), true)

  const dlCdn = JSON.parse(await platAgent._tools.get('ctf_download_attachment').execute({
    url: `${platformOrigin}/files/redirect-to-cdn`,
    subdir: 'p1',
  }))
  assert.deepEqual(fs.readFileSync(dlCdn.path), cdnPayload)
  assert.equal(cdnRequests.length, 1)
  assert.equal(cdnRequests[0].auth, undefined)
  assert.equal(cdnRequests[0].cookie, undefined)

  // 5. Test ctf_challenge_publish auto-download ON vs OFF (using platform-relative URL!)
  const importId = ctrl.state.ctfImport.importId
  const pubOn = JSON.parse(await platAgent._tools.get('ctf_challenge_publish').execute({
    importId,
    challenges: [{
      id: '101',
      title: 'AutoDL On',
      category: 'Misc',
      description: 'desc 101',
      attachmentUrls: ['/files/chall.bin'],
      needsRemote: false,
    }],
  }))
  assert.equal(pubOn.createdCount, 1)
  const ch1Id = pubOn.created[0].challengeId
  const ch1 = ctrl.state.challenges[ch1Id]
  assert.equal(ch1.hasAttachments, true)
  assert.equal(ch1.attachments.length, 1)
  assert.equal(ch1.attachments[0].file, 'real_chall.zip')
  assert.equal(fs.existsSync(path.join(ch1.absDir, '附件', 'real_chall.zip')), true)

  ctrl.updateSettings({ autoDownloadAttachments: false })
  const pubOff = JSON.parse(await platAgent._tools.get('ctf_challenge_publish').execute({
    importId,
    challenges: [{
      id: '102',
      title: 'AutoDL Off',
      category: 'Misc',
      description: 'desc 102',
      attachmentUrls: [`${platformOrigin}/files/chall.bin`],
      needsRemote: false,
    }],
  }))
  const ch2Id = pubOff.created[0].challengeId
  const ch2 = ctrl.state.challenges[ch2Id]
  assert.equal(ch2.hasAttachments, false)
  assert.equal(ch2.attachments.length, 0)

  // Re-enable auto-download, test downloadChallengeAttachments on ch2 and createChallenge with attachmentUrls
  ctrl.updateSettings({ autoDownloadAttachments: true })
  const dlExist = await ctrl.downloadChallengeAttachments(ch2Id, [`${platformOrigin}/files/chall.bin`])
  assert.equal(dlExist.downloadResult.downloaded.length, 1)
  assert.equal(ctrl.state.challenges[ch2Id].hasAttachments, true)

  const afterCreate = await ctrl.createChallenge({
    title: 'ManualUrl',
    category: 'Web',
    description: 'with url',
    needsRemote: false,
    attachmentUrls: [`${platformOrigin}/files/chall.bin`],
  })
  const ch3 = afterCreate.challenges.find(c => c.title === 'ManualUrl')
  assert.equal(ch3.hasAttachments, true)
  assert.equal(ch3.attachments[0].file, 'real_chall.zip')

  // 6. Test instant flag_found events + autoSubmitFlag switch enforcement + multi-manual queue
  const seenEvents = []
  const unsubEvents = ctrl.subscribeEvents((ev) => seenEvents.push(ev))
  ctrl.ctfReportFlag(ch1Id, 'FLAG{first_candidate}', 'proof 1')
  assert.equal(ctrl.state.challenges[ch1Id].status, 'candidate')
  assert.equal(ctrl.state.challenges[ch1Id].submissionStatus, null)
  assert.equal(ctrl.state.ctfImport.submitQueue.length, 0)
  assert.equal(seenEvents.some(e => e.type === 'flag_found' && e.payload.kind === 'candidate' && e.payload.flag === 'FLAG{first_candidate}' && e.payload.autoSubmitFlag === false), true)

  // Must hard-block ctf_submit_flag_http when auto-submit is OFF and not manually triggered
  await assert.rejects(() => platAgent._tools.get('ctf_submit_flag_http').execute({
    challengeId: ch1Id,
    url: `${platformOrigin}/api/v1/challenges/attempt`,
    body: { challenge_id: 101, submission: 'FLAG{first_candidate}' },
  }))

  // Turn auto-submit ON -> existing candidate auto-enqueues and pumps
  ctrl.updateSettings({ autoSubmitFlag: true })
  await new Promise((r) => setTimeout(r, 40))
  assert.equal(ctrl.state.ctfImport.submittingChallengeId, ch1Id)

  // Cross-origin submit URL must be blocked
  await assert.rejects(() => platAgent._tools.get('ctf_submit_flag_http').execute({
    challengeId: ch1Id,
    url: `${cdnOrigin}/api/v1/challenges/attempt`,
    body: { challenge_id: 101, submission: 'FLAG{first_candidate}' },
  }))

  // Same-origin submit succeeds and carries Token + Cookie
  const sub1 = JSON.parse(await platAgent._tools.get('ctf_submit_flag_http').execute({
    challengeId: ch1Id,
    url: `${platformOrigin}/api/v1/challenges/attempt`,
    body: { challenge_id: 101, submission: 'FLAG{first_candidate}' },
  }))
  assert.equal(sub1.ok, true)
  assert.equal(sub1.json.data.status, 'correct')
  assert.equal(submitPayloads.length, 1)
  assert.equal(submitPayloads[0].auth, 'Token SYNTH_TEST_TOKEN_2288')
  assert.equal(submitPayloads[0].cookie, 'session=SYNTH_COOKIE_7744')

  await platAgent._tools.get('ctf_challenge_submit_result').execute({
    challengeId: ch1Id,
    status: 'accepted',
    message: 'Accepted',
  })
  assert.equal(ctrl.state.challenges[ch1Id].status, 'solved')
  assert.equal(fs.readFileSync(path.join(ch1.absDir, '本题flag.txt'), 'utf8').trim(), 'FLAG{first_candidate}')
  assert.equal(seenEvents.some(e => e.type === 'flag_found' && e.payload.kind === 'solved' && e.payload.flag === 'FLAG{first_candidate}'), true)

  // Turn auto-submit OFF -> queue TWO manual submissions (ch2 & ch3) and verify duplicate rejection + sequential pumping
  ctrl.updateSettings({ autoSubmitFlag: false })
  assert.equal(ctrl.uiState().settings.autoSubmitFlag, false)
  ctrl.ctfReportFlag(ch2Id, 'FLAG{manual_submit_ok}', 'proof 2')
  ctrl.ctfReportFlag(ch3.id, 'FLAG{manual_submit_second}', 'proof 3')
  assert.equal(ctrl.state.challenges[ch2Id].submissionStatus, null)
  assert.equal(ctrl.state.challenges[ch3.id].submissionStatus, null)
  assert.equal(ctrl.state.ctfImport.submitQueue.length, 0)

  ctrl.submitChallengeNow(ch2Id)
  ctrl.submitChallengeNow(ch3.id)
  await new Promise((r) => setTimeout(r, 40))
  assert.equal(ctrl.state.ctfImport.submittingChallengeId, ch2Id)
  assert.equal(ctrl.state.ctfImport.submittingManual, true)
  assert.throws(() => ctrl.submitChallengeNow(ch2Id))
  assert.equal(ctrl.uiState().settings.autoSubmitFlag, false)

  const sub2 = JSON.parse(await platAgent._tools.get('ctf_submit_flag_http').execute({
    challengeId: ch2Id,
    url: `${platformOrigin}/api/v1/challenges/attempt`,
    body: { challenge_id: 102, submission: 'FLAG{manual_submit_ok}' },
  }))
  assert.equal(sub2.ok, true)
  await platAgent._tools.get('ctf_challenge_submit_result').execute({
    challengeId: ch2Id,
    status: 'accepted',
    message: 'Accepted',
  })
  assert.equal(ctrl.state.challenges[ch2Id].status, 'solved')
  assert.equal(ctrl.state.settings.autoSubmitFlag, false)

  // ch3 (second manual item) must automatically advance into submitting state
  await new Promise((r) => setTimeout(r, 40))
  assert.equal(ctrl.state.ctfImport.submittingChallengeId, ch3.id)
  assert.equal(ctrl.state.ctfImport.submittingManual, true)
  const sub3 = JSON.parse(await platAgent._tools.get('ctf_submit_flag_http').execute({
    challengeId: ch3.id,
    url: `${platformOrigin}/api/v1/challenges/attempt`,
    body: { challenge_id: 103, submission: 'FLAG{manual_submit_second}' },
  }))
  assert.equal(sub3.ok, true)
  await platAgent._tools.get('ctf_challenge_submit_result').execute({
    challengeId: ch3.id,
    status: 'accepted',
    message: 'Accepted',
  })
  assert.equal(ctrl.state.challenges[ch3.id].status, 'solved')
  unsubEvents()

  // 7. Test index.js SSE endpoint /ctf-plugin/api/events delivers ready + immediate flag_found push & cleans up
  let registeredHandler = null
  const effectCleanups = []
  const sseCtx = {
    on: (name, fn) => {
      if (!eventHooks.has(name)) eventHooks.set(name, [])
      eventHooks.get(name).push(fn)
    },
    agents: mockCtx.agents,
    workspaceRegistry: mockCtx.workspaceRegistry,
    sessionController: mockCtx.sessionController,
    sessionTitle: mockCtx.sessionTitle,
    approval: mockCtx.approval,
    webServer: {
      register: ({ handler }) => { registeredHandler = handler; return () => {} },
    },
    effect: (fn) => { const c = fn(); if (typeof c === 'function') effectCleanups.push(c) },
  }
  applyPlugin(sseCtx)
  const reqSse = new EventEmitter()
  reqSse.method = 'GET'
  reqSse.url = '/ctf-plugin/api/events'
  const sseChunks = []
  const resSse = new EventEmitter()
  resSse.writableEnded = false
  resSse.destroyed = false
  resSse.writeHead = () => {}
  resSse.write = (chunk) => { sseChunks.push(String(chunk)); return true }
  resSse.end = () => { resSse.writableEnded = true }
  await registeredHandler(reqSse, resSse)
  assert.equal(sseChunks.join('').includes('event: ready'), true)
  // Trigger a new candidate on a fresh challenge via HTTP API route (controller inside applyPlugin shares tmpRoot state)
  const reqCreate = Object.assign(new EventEmitter(), {
    method: 'POST',
    url: '/ctf-plugin/api/challenge/create',
    async *[Symbol.asyncIterator]() {
      yield Buffer.from(JSON.stringify({ category: 'Misc', title: 'SseTest', description: 'sse demo', needsRemote: false }))
    },
  })
  let createResp = ''
  const resCreate = {
    headersSent: false,
    writeHead() { this.headersSent = true },
    end(b) { createResp = String(b ?? '') },
  }
  await registeredHandler(reqCreate, resCreate)
  await new Promise((r) => setTimeout(r, 30))
  const sseCh = JSON.parse(createResp).challenges.find(c => c.title === 'SseTest')
  const sseSolverAgent = agents.get(sseCh.solverSessionId)
  assert.equal(sseSolverAgent._tools.has('ctf_report_flag'), true)
  await sseSolverAgent._tools.get('ctf_report_flag').execute({ flag: 'FLAG{sse_instant_push}', evidence: 'live' })
  const sseJoined = sseChunks.join('')
  assert.equal(sseJoined.includes('event: flag_found'), true)
  assert.equal(sseJoined.includes('FLAG{sse_instant_push}'), true)
  reqSse.emit('close')
  for (const cleanup of effectCleanups) cleanup()

  // 8. Test Baidu Pan & cloud-share extraction, local import (with path-traversal block & .downloading skip), and live auto-watch
  const extracted = extractCloudLinks([
    '附件1: https://pan.baidu.com/s/1abcDEF?pwd=ab12',
    '附件2: https://pan.baidu.com/s/1xyzQWE 提取码：cd34',
    '附件3: https://pan.baidu.com/share/init?surl=zzz999 密码: ef56',
    '附件4: https://yun.baidu.com/s/1www111',
    '附件5: https://www.123pan.com/s/demo-999 提取码: gh78',
    '重复: https://pan.baidu.com/s/1xyzQWE',
  ].join('\n'))
  assert.equal(extracted.length, 5)
  assert.equal(extracted.find(x => x.url.includes('1abcDEF')).pwd, 'ab12')
  assert.equal(extracted.find(x => x.url.includes('1xyzQWE')).urlWithPwd, 'https://pan.baidu.com/s/1xyzQWE?pwd=cd34')
  assert.equal(extracted.find(x => x.url.includes('zzz999')).pwd, 'ef56')
  assert.equal(extracted.find(x => x.url.includes('123pan.com')).provider, '123pan')

  const tmpBaiduDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-baidu-dl-'))
  const tmpOutsideFile = path.join(os.tmpdir(), `vg-outside-${Date.now()}.txt`)
  fs.writeFileSync(tmpOutsideFile, 'outside')
  try {
    const baiduCreated = await ctrl.createChallenge({
      title: 'BaiduMisc',
      category: 'Misc',
      description: '附件在百度网盘：https://pan.baidu.com/s/1CTFdemo 提取码：k9m2',
      needsRemote: false,
      attachmentUrls: ['https://pan.baidu.com/s/1CTFdemo'],
    })
    const chBd = baiduCreated.challenges.find(c => c.title === 'BaiduMisc')
    assert.equal(chBd.hasAttachments, false)
    assert.equal(chBd.cloudLinks.length, 1)
    assert.equal(chBd.cloudLinks[0].pwd, 'k9m2')
    assert.equal(chBd.cloudLinks[0].urlWithPwd, 'https://pan.baidu.com/s/1CTFdemo?pwd=k9m2')

    ctrl.setBaiduDownloadDirs([tmpBaiduDir])
    fs.writeFileSync(path.join(tmpBaiduDir, 'partial.zip.baiduyun.p.downloading'), 'half')
    fs.writeFileSync(path.join(tmpBaiduDir, 'thunder.zip.xltd'), 'half')
    fs.writeFileSync(path.join(tmpBaiduDir, 'quark.bin.quarktmp'), 'half')
    fs.writeFileSync(path.join(tmpBaiduDir, 'chrome.tar.crdownload'), 'half')
    fs.writeFileSync(path.join(tmpBaiduDir, 'manual_bd.zip'), 'PK\x03\x04MANUAL_BD')
    const subBd = path.join(tmpBaiduDir, 'BaiduMiscFolder')
    fs.mkdirSync(subBd)
    fs.writeFileSync(path.join(subBd, 'inner.txt'), 'folder_payload')

    const scanRes = ctrl.scanBaiduDownloads(chBd.id)
    assert.equal(scanRes.items.some(i => i.name.includes('downloading') || i.name.includes('.xltd') || i.name.includes('.quarktmp') || i.name.includes('.crdownload')), false)
    assert.equal(scanRes.items.some(i => i.name === 'manual_bd.zip'), true)
    assert.equal(scanRes.items.some(i => i.name === 'BaiduMiscFolder' && i.matchesTitle === true), true)

    // Path traversal outside authorized download dir must be rejected
    await assert.rejects(() => ctrl.importFromBaiduDownloads({ challengeId: chBd.id, sourcePaths: [tmpOutsideFile] }))

    // Manual import of file + folder copies cleanly and updates hasAttachments
    const impRes = await ctrl.importFromBaiduDownloads({
      challengeId: chBd.id,
      sourcePaths: [path.join(tmpBaiduDir, 'manual_bd.zip'), subBd],
    })
    assert.equal(impRes.imported.length, 2)
    assert.equal(ctrl.state.challenges[chBd.id].hasAttachments, true)

    // Live auto-watch test: ignores .baiduyun.p.downloading, auto-imports after rename + 2 stable ticks
    const watchEvents = []
    const unsubWatch = ctrl.subscribeEvents((ev) => watchEvents.push(ev))
    await ctrl.startBaiduHandoff({
      challengeId: chBd.id,
      url: 'https://pan.baidu.com/s/1CTFdemo',
      pwd: 'k9m2',
      openClient: false,
      startWatch: true,
      watchIntervalMs: 80,
    })
    const partPath = path.join(tmpBaiduDir, 'watch_chall.zip.baiduyun.p.downloading')
    const donePath = path.join(tmpBaiduDir, 'watch_chall.zip')
    fs.writeFileSync(partPath, 'PK\x03\x04WIP')
    await new Promise((r) => setTimeout(r, 220))
    assert.equal(watchEvents.some(e => e.type === 'state_changed' && e.payload.reason === 'baidu_auto_imported'), false)

    fs.renameSync(partPath, donePath)
    await new Promise((r) => setTimeout(r, 450))
    unsubWatch()
    assert.equal(watchEvents.some(e => e.type === 'state_changed' && e.payload.reason === 'baidu_auto_imported' && e.payload.files.includes('watch_chall.zip')), true)
    assert.equal(fs.existsSync(path.join(ctrl.state.challenges[chBd.id].absDir, '附件', 'watch_chall.zip')), true)
    assert.equal(ctrl.baiduUi().watch, null)
  } finally {
    ctrl.stopBaiduWatchInternal()
    fs.rmSync(tmpBaiduDir, { recursive: true, force: true })
    fs.rmSync(tmpOutsideFile, { force: true })
  }

  // 9. Test 12+ multi-cloud providers, direct-link rewrites, metadata auto-recognition, and description direct URL auto-download
  const multiText = [
    'https://pan.baidu.com/s/1baidudemo a1b2',
    'https://pan.quark.cn/s/quarkdemo 提取码：q1w2',
    'https://www.alipan.com/s/alidemo 密码: a2b3',
    'https://www.123684.com/s/p123demo pwd=c3d4',
    'https://wwa.lanzoum.com/ilanzou 访问码: e4f5',
    'https://share.weiyun.com/wy123',
    'https://cloud.189.cn/t/t189demo',
    'https://caiyun.139.com/m/i?139demo',
    'https://pan.xunlei.com/s/xldemo',
    'https://mega.nz/file/megademo#key',
    'https://1drv.ms/u/s!oddemo',
    'https://gofile.io/d/gfdemo',
  ].join('\n')
  const multiLinks = extractCloudLinks(multiText)
  const provSet = new Set(multiLinks.map(x => x.provider))
  for (const p of ['baidu', 'quark', 'alipan', '123pan', 'lanzou', 'weiyun', '189cloud', '139cloud', 'thunder', 'mega', 'onedrive', 'gofile']) {
    assert.equal(provSet.has(p), true, `missing provider ${p}`)
  }
  assert.equal(multiLinks.find(x => x.provider === 'baidu').pwd, 'a1b2')
  assert.equal(multiLinks.find(x => x.provider === 'quark').pwd, 'q1w2')
  assert.equal(multiLinks.find(x => x.provider === 'lanzou').pwd, 'e4f5')

  const directList = extractDirectAttachmentUrls([
    'https://drive.google.com/file/d/1AbCdEfGhIjKlMnOpQrStUv/view?usp=sharing',
    'https://www.dropbox.com/s/abc123/chall.zip?dl=0',
    'https://pixeldrain.com/u/pd12345',
    'https://github.com/org/repo/blob/main/dist/chall.bin',
    'https://bucket.oss-cn-hangzhou.aliyuncs.com/ctf/task.7z',
    'http://127.0.0.1:9999/secret.zip',
  ].join('\n'))
  assert.equal(directList.some(d => d.url === 'https://drive.google.com/uc?export=download&id=1AbCdEfGhIjKlMnOpQrStUv'), true)
  assert.equal(directList.some(d => d.url.includes('dropbox.com/s/abc123/chall.zip') && d.url.includes('dl=1')), true)
  assert.equal(directList.some(d => d.url === 'https://pixeldrain.com/api/file/pd12345'), true)
  assert.equal(directList.some(d => d.url === 'https://raw.githubusercontent.com/org/repo/main/dist/chall.bin'), true)
  assert.equal(directList.some(d => d.provider === 'oss'), true)
  assert.equal(directList.some(d => d.url.includes('127.0.0.1')), false)

  const metaRes = extractChallengeMetadata({
    title: 'easy_heap',
    description: 'libc glibc uaf 题目！解压密码：ctf2026\n格式：DASCTF{uuid}\n连接方式：nc 10.20.30.40 9999\n网盘：https://pan.quark.cn/s/qdemo 提取码：88ab',
    filenames: ['pwn', 'libc.so.6'],
  })
  assert.equal(metaRes.inferredCategory.category, 'Pwn')
  assert.deepEqual(metaRes.archivePasswords, ['ctf2026'])
  assert.equal(metaRes.flagFormat, 'DASCTF{uuid}')
  assert.equal(metaRes.suggestNeedsRemote, true)
  assert.equal(metaRes.cloudLinks[0].provider, 'quark')

  // Verify controller analyzeChallengeText + auto-saving archivePasswords/flagFormat/remoteEndpoints
  const autoMetaCh = await ctrl.createChallenge({
    title: 'MetaAuto',
    category: 'Misc',
    description: '解压密码：pass999\nflag格式：FLAG{demo_fmt}\nnc 1.2.3.4 1337',
    needsRemote: true,
  })
  const chMeta = autoMetaCh.challenges.find(c => c.title === 'MetaAuto')
  assert.deepEqual(chMeta.archivePasswords, ['pass999'])
  assert.equal(chMeta.flagFormat, 'FLAG{demo_fmt}')
  assert.equal(chMeta.remoteEndpoints.length >= 1, true)
  const mPrompt = ctrl.buildChallengePrompt(ctrl.state.challenges[chMeta.id])
  assert.equal(mPrompt.includes('pass999'), true)
  assert.equal(mPrompt.includes('FLAG{demo_fmt}'), true)

  // 10. Test ComputeNodeStore AES-256-GCM CRUD, ~/.ssh/config discovery, remote hard-gate, and Node<->Python AES interop
  const computeStore = new ComputeNodeStore(tmpHome, vault)
  const savedNode = computeStore.upsert({
    name: 'GPU-Box',
    host: '198.51.100.10',
    port: 2222,
    user: 'ctf',
    authType: 'password',
    password: 'SYNTH_NODE_PW_XYZ9',
    passphrase: '',
    workdir: '/tmp/ctf-gpu',
    publicHost: '198.51.100.10',
    tags: 'gpu, oob',
  })
  assert.equal(savedNode.hasPassword, true)
  assert.equal('password' in savedNode, false)
  assert.equal('passphrase' in savedNode, false)
  const maskedNodes = computeStore.listMasked()
  assert.equal(maskedNodes.length, 1)
  assert.equal(maskedNodes[0].hasPassword, true)
  assert.equal('password' in maskedNodes[0], false)

  const rawNodesEnc = fs.readFileSync(path.join(tmpHome, 'vanguard-ctf-nodes.enc.json'), 'utf8')
  assert.equal(rawNodesEnc.includes('SYNTH_NODE_PW_XYZ9'), false)

  const tmpSshCfg = path.join(tmpHome, 'ssh_config_test')
  fs.writeFileSync(tmpSshCfg, [
    'Host *',
    '  ServerAliveInterval 30',
    'Host github.com',
    '  HostName github.com',
    '  User git',
    '  Host ctf-box',
    '    HostName 203.0.113.7',
    '    User root',
    '    Port 22022',
    '  Host ctf-box',
    '    HostName 203.0.113.99',
    'Host jump-node',
    '  HostName 203.0.113.8',
    '  ProxyJump bastion',
  ].join('\n'), 'utf8')
  const discoveredSsh = discoverSshConfigHosts(tmpSshCfg)
  assert.equal(discoveredSsh.length, 2)
  assert.equal(discoveredSsh[0].alias, 'ctf-box')
  assert.equal(discoveredSsh[0].host, '203.0.113.7')
  assert.equal(discoveredSsh[0].port, 22022)
  assert.equal(discoveredSsh[1].alias, 'jump-node')
  assert.equal(discoveredSsh[1].proxyJump, 'bastion')

  // Prompt includes masked node summary when enabled, omits when disabled
  const promptWithRemote = ctrl.buildChallengePrompt(ctrl.state.challenges[chMeta.id])
  assert.equal(promptWithRemote.includes('GPU-Box'), true)
  assert.equal(promptWithRemote.includes('SYNTH_NODE_PW_XYZ9'), false)

  ctrl.updateComputeSettings({ remoteExecEnabled: false })
  const promptNoRemote = ctrl.buildChallengePrompt(ctrl.state.challenges[chMeta.id])
  assert.equal(promptNoRemote.includes('GPU-Box'), false)
  await assert.rejects(() => ctrl.probeCompute({ target: 'remote', nodeId: savedNode.id }), /关闭/)
  await assert.rejects(() => ctrl.syncChallengeToCompute({ challengeId: chMeta.id, target: 'remote', nodeId: savedNode.id }), /关闭/)
  ctrl.updateComputeSettings({ remoteExecEnabled: true })

  // Cross-language Node -> Python AES-256-GCM decryption interop
  const pyForInterop = findPython()
  const ctfkitScript = path.resolve(HERE, '..', 'dsh-guosai-preset', 'tools', 'ctfkit.py')
  const pyListRaw = execFileSync(pyForInterop, ['-X', 'utf8', ctfkitScript, 'remote', 'list', '--ssh-config', tmpSshCfg], {
    env: { ...process.env, DSH_HOME: tmpHome },
    encoding: 'utf8',
    timeout: 15000,
  })
  const pyList = JSON.parse(pyListRaw)
  assert.equal(pyList.ok, true)
  assert.equal(pyList.saved_nodes.length, 1)
  assert.equal(pyList.saved_nodes[0].name, 'GPU-Box')
  assert.equal(pyList.saved_nodes[0].hasPassword, true)
  assert.equal('password' in pyList.saved_nodes[0], false)
  assert.equal(pyListRaw.includes('SYNTH_NODE_PW_XYZ9'), false)
  assert.equal(pyList.ssh_config_nodes.length, 2)
  assert.equal(pyList.ssh_config_nodes[0].alias, 'ctf-box')

  // Default discoverSshConfig=false hides ambient ~/.ssh/config hosts unless explicitly opted in or --ssh-config passed
  const defaultComputeUi = ctrl.computeUi(true)
  assert.equal(defaultComputeUi.discoverSshConfig, false)
  assert.equal(defaultComputeUi.sshConfigNodes.length, 0)
  assert.equal(defaultComputeUi.nodes.length, 1)
  assert.equal(defaultComputeUi.nodes[0].name, 'GPU-Box')
  const pyListDefaultRaw = execFileSync(pyForInterop, ['-X', 'utf8', ctfkitScript, 'remote', 'list'], {
    env: { ...process.env, DSH_HOME: tmpHome },
    encoding: 'utf8',
    timeout: 15000,
  })
  const pyListDefault = JSON.parse(pyListDefaultRaw)
  assert.equal(pyListDefault.ok, true)
  assert.equal(pyListDefault.discoverSshConfig, false)
  assert.equal(pyListDefault.ssh_config_nodes.length, 0)
  assert.equal(pyListDefault.saved_nodes.length, 1)
  assert.equal(pyListDefault.nodes.length, 1)
  ctrl.updateComputeSettings({ discoverSshConfig: true })
  assert.equal(ctrl.computeUi(true).discoverSshConfig, true)
  const pyListOptIn = JSON.parse(execFileSync(pyForInterop, ['-X', 'utf8', ctfkitScript, 'remote', 'list'], {
    env: { ...process.env, DSH_HOME: tmpHome },
    encoding: 'utf8',
    timeout: 15000,
  }))
  assert.equal(pyListOptIn.discoverSshConfig, true)
  ctrl.updateComputeSettings({ discoverSshConfig: false })
  const clientSrcCheck = fs.readFileSync(path.resolve(HERE, '..', 'dsh-ctf', 'client.js'), 'utf8')
  assert.equal(clientSrcCheck.includes('dsh-ctf-agent0-card'), true)
  assert.equal(clientSrcCheck.includes('discoverSshConfig'), true)

  computeStore.remove(savedNode.id)
  assert.equal(computeStore.listMasked().length, 0)

  // 11. Test v1.6.0-vanguard: auto-router, flag format guard, unlimited 1-challenge-1-agent pool, manual triage, auto container ops, Windows node & batch imports
  const rSqli = classifyAndRouteChallenge({ title: 'ez_sqli', description: 'blind sql injection mysql login bypass' })
  assert.equal(rSqli.skills.includes('sqli-sql-injection'), true)
  const rHeap = classifyAndRouteChallenge({ title: 'babyheap', description: 'glibc 2.39 tcache uaf' })
  assert.equal(rHeap.skills.includes('ctf-pwn'), true)
  assert.equal(rHeap.recommendedCompute, 'wsl')
  const rPe = classifyAndRouteChallenge({ title: 'win_re', description: 'windows pe exe with veh anti-debug', filenames: ['crack.exe'] })
  assert.equal(rPe.skills.includes('ctf-reverse'), true)
  assert.equal(rPe.recommendedCompute, 'remote_windows')
  const rRsa = classifyAndRouteChallenge({ title: 'rsa_leak', description: 'rsa modulus n e dp leak lattice lll' })
  assert.equal(rRsa.skills.includes('ctf-crypto'), true)
  const rPcap = classifyAndRouteChallenge({ title: 'cap', description: 'wireshark pcap usb keyboard', filenames: ['traffic.pcapng'] })
  assert.equal(rPcap.skills.includes('ctf-forensics'), true)
  const rAi = classifyAndRouteChallenge({ title: 'llm_jail', description: 'prompt injection rag agent' })
  assert.equal(rAi.skills.includes('ctf-ai-ml'), true)
  const rCkks = classifyAndRouteChallenge({ title: 'CKKS', description: 'tenseal homomorphic encryption small-order' })
  assert.equal(rCkks.skills.includes('ctf-crypto'), true)
  const rKdbx = classifyAndRouteChallenge({ title: 'swan', description: 'kdbx keepass vnc rfb marshal pcap magic zlib' })
  assert.equal(rKdbx.skills.includes('ctf-forensics'), true)
  const rVeh = classifyAndRouteChallenge({ title: 'EasyVEH', description: 'windows vectoredexception isdebuggerpresent overlapping', filenames: ['EasyVEH.exe'] })
  assert.equal(rVeh.skills.includes('ctf-reverse'), true)
  const rPrune = classifyAndRouteChallenge({ title: 'CipherNeuron', description: 'pruning mask fisher softmax logits audit_snapshot.npz' })
  assert.equal(rPrune.skills.includes('ctf-ai-ml'), true)

  assert.equal(validateFlagFormat('DASCTF{abc_123}', 'DASCTF{}').matched, true)
  assert.equal(validateFlagFormat('flag{wrong}', 'DASCTF{}').matched, false)
  assert.equal(validateFlagFormat('CISCN{12345678-1234-1234-1234-123456789abc}', 'CISCN{uuid}').matched, true)
  assert.equal(validateFlagFormat('CISCN{not_a_uuid}', 'CISCN{uuid}').matched, false)
  assert.equal(validateFlagFormat('FLAG{1234567890abcdef1234567890abcdef}', '/^FLAG\\{[0-9a-f]{32}\\}$/').matched, true)

  // Stage mode (autoStartSolvers = false), manual edit, unlimited 1-challenge-1-agent startAll, stopChallenge, and bounded queue
  ctrl.updateSettings({ autoStartSolvers: false, autoManageContainers: true, maxConcurrentAgents: 0, maxActiveContainers: 1, contestFlagFormat: 'DASCTF{}' })
  const stagedA = ctrl.createChallengeEntry({ title: 'StagedA', categoryName: '未分类', description: 'sql injection login', needsRemote: true })
  const stagedB = ctrl.createChallengeEntry({ title: 'StagedB', categoryName: 'Pwn', description: 'tcache heap uaf', needsRemote: true })
  assert.equal(stagedA.category, 'Web')
  assert.equal(ctrl.state.challenges[stagedA.id].status, 'staged')
  assert.equal(ctrl.state.challenges[stagedB.id].status, 'staged')
  assert.notEqual(stagedA.solverSessionId, stagedB.solverSessionId)

  // Manual triage override
  ctrl.updateChallenge(stagedA.id, { category: 'Web', preferredSkills: ['waf-bypass-techniques', 'sqli-sql-injection'], flagFormat: 'DASCTF{uuid}', customNotes: '重点看 X-Forwarded-For', priority: 'high' })
  const upA = ctrl.state.challenges[stagedA.id]
  assert.deepEqual(upA.preferredSkills, ['waf-bypass-techniques', 'sqli-sql-injection'])
  assert.equal(upA.flagFormat, 'DASCTF{uuid}')
  assert.equal(upA.priority, 'high')
  const upPrompt = ctrl.buildChallengePrompt(upA)
  assert.equal(upPrompt.includes('waf-bypass-techniques'), true)
  assert.equal(upPrompt.includes('重点看 X-Forwarded-For'), true)
  assert.equal(upPrompt.includes('DASCTF{uuid}'), true)

  // Start all concurrently (maxConcurrentAgents = 0 -> unlimited! Also resumes any idle/stalled solving challenges)
  const startAllRes = await ctrl.startAllChallenges()
  assert.equal(startAllRes.started >= 2, true, `expected >= 2 started, got ${startAllRes.started}`)
  assert.equal(['creating', 'solving'].includes(ctrl.state.challenges[stagedA.id].status), true)
  assert.equal(['creating', 'solving'].includes(ctrl.state.challenges[stagedB.id].status), true)
  assert.equal(startAllRes.queued, 0)
  await new Promise(r => setTimeout(r, 30))

  // Stop stagedB and test bounded queue (maxConcurrentAgents = 1)
  ctrl.stopChallenge(stagedB.id)
  assert.equal(ctrl.state.challenges[stagedB.id].status, 'paused')
  ctrl.updateSettings({ maxConcurrentAgents: 1, autoStartSolvers: true })
  const qCh = ctrl.createChallengeEntry({ title: 'QueuedC', categoryName: 'Crypto', description: 'rsa dp leak', needsRemote: false })
  assert.equal(['queued', 'solving', 'creating'].includes(ctrl.state.challenges[qCh.id].status), true)
  ctrl.updateSettings({ maxConcurrentAgents: 0 })

  // Contest flag format warning in ctfReportFlag (soft warning, never drops flag!)
  const flagEvents = []
  const unsubFmt = ctrl.subscribeEvents(e => flagEvents.push(e))
  const fmtReply = ctrl.ctfReportFlag(stagedA.id, 'wrong_prefix{oops}', 'test')
  unsubFmt()
  assert.equal(fmtReply.includes('格式提醒'), true)
  assert.equal(ctrl.state.challenges[stagedA.id].candidateFlag, 'wrong_prefix{oops}')
  assert.equal(ctrl.state.challenges[stagedA.id].flagFormatCheck.matched, false)
  assert.equal(flagEvents.some(e => e.type === 'flag_found' && e.payload.flagFormatCheck?.matched === false), true)

  // Auto container lifecycle: ctfWaitForRemote -> agent0 queue -> ctf_container_result(running) -> markChallengeSolved -> stop queued
  ctrl.state.ctfImport.roles.platform.sessionId = ctrl.state.ctfImport.roles.platform.sessionId || 'plat-test'
  ctrl.state.ctfImport.submittingChallengeId = null
  ctrl.state.ctfImport.containerOp = null
  ctrl.state.ctfImport.containerQueue = []
  ctrl.state.ctfImport.activeContainers = []
  ctrl.ctfWaitForRemote(stagedB.id, 'need nc container')
  assert.equal(ctrl.state.challenges[stagedB.id].container.status, 'starting')
  ctrl.state.ctfImport.containerOp = { id: 'cnt_test', challengeId: stagedB.id, action: 'start' }
  ctrl.state.ctfImport.containerQueue = []
  await ctrl.recordContainerResult(null, { challengeId: stagedB.id, status: 'running', endpoint: 'nc 10.0.0.9 1337', message: 'ok' })
  assert.equal(ctrl.state.challenges[stagedB.id].container.status, 'running')
  assert.equal(ctrl.state.challenges[stagedB.id].remoteText, 'nc 10.0.0.9 1337')
  ctrl.markChallengeSolved(ctrl.state.challenges[stagedB.id], 'DASCTF{12345678-1234-1234-1234-123456789abc}', 'user')
  assert.equal(ctrl.state.challenges[stagedB.id].container.status, 'stopping')

  // Batch vault import + batch Linux/Windows remote server import + Node->Python osType interop
  const vbRes = ctrl.importVaultBatch([
    '# comment line',
    'Match1 | https://m1.example.com | password | team1 | SYNTH_BV_PW1',
    'Match2 | https://m2.example.com | token | bot2 | SYNTH_BV_TOK2',
  ].join('\n'))
  assert.equal(vbRes.imported.length, 2)
  assert.equal(vbRes.errors.length, 0)

  const nbRes = ctrl.importComputeNodesBatch([
    'LinuxBox | linux | 198.51.100.20 | 22 | root | password | SYNTH_LX_PW | 198.51.100.20 | gpu,oob',
    'WinBox | windows | 198.51.100.21 | 22 | Administrator | password | SYNTH_WN_PW | | re,pe',
  ].join('\n'))
  assert.equal(nbRes.imported.length, 2)
  assert.equal(nbRes.imported.find(n => n.name === 'WinBox').osType, 'windows')
  assert.equal(nbRes.imported.find(n => n.name === 'WinBox').workdir, 'C:/ctf-work')

  const pyListWinRaw = execFileSync(pyForInterop, ['-X', 'utf8', ctfkitScript, 'remote', 'list', '--ssh-config', tmpSshCfg], {
    env: { ...process.env, DSH_HOME: tmpHome },
    encoding: 'utf8',
    timeout: 15000,
  })
  const pyListWin = JSON.parse(pyListWinRaw)
  assert.equal(pyListWin.saved_nodes.find(n => n.name === 'WinBox').osType, 'windows')
  assert.equal(pyListWin.saved_nodes.find(n => n.name === 'LinuxBox').osType, 'linux')
  assert.equal(pyListWinRaw.includes('SYNTH_WN_PW'), false)

  // 12. Test v1.6.1-vanguard: multi-platform fingerprinter, encrypted adapter fast-path, strict submit-before-stop rotation, dynamic multi-slot concurrency, smart priority, watchdog recovery, and UI CSS fixes
  const mkMock = async (handler) => {
    const srv = http.createServer(handler)
    const port = await listenServer(srv)
    return { srv, url: `http://127.0.0.1:${port}` }
  }
  const ctfdMock = await mkMock((req, res) => {
    if (req.url === '/api/v1/challenges') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ success: true, data: [] }))
      return
    }
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end('<html><head><title>DemoCTFd</title><script src="/themes/core/static/js/app.js"></script></head><body>csrfNonce</body></html>')
  })
  const gzMock = await mkMock((req, res) => {
    if (req.url === '/api/game') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify([{ id: 1, title: 'DemoGZ', start: 0 }]))
      return
    }
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end('<html><head><title>GZCTF</title></head><body>GZCTF</body></html>')
  })
  const genericMock = await mkMock((req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end('<html><head><title>CustomCTF</title><script src="/static/main.js"></script></head><body>hi</body></html>')
  })
  const cyberEventLog = []
  let cyberReturn401 = false
  let cyberStartDelayMs = 80
  let cyberActiveStarts = 0
  let cyberMaxConcurrentStarts = 0
  let cyberStopCount = 0
  let cyberPortSeq = 41000
  const cyberMock = await mkMock((req, res) => {
    let body = ''
    req.on('data', c => { body += c })
    req.on('end', () => {
      if (req.url?.startsWith('/api/ct/web/jeopardy_race/race/?timeover=0')) {
        res.writeHead(401, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ code: 'AD-002005', success: false, detail: 'Unauthorized' }))
        return
      }
      if (req.url === '/page/ct/contest/flag/9999aaaa/ContestPage') {
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end('<html><head><title>Cyber</title><script src="/page/ct/cyber.123.js"></script></head></html>')
        return
      }
      if (cyberReturn401) {
        res.writeHead(401, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ code: 'AD-002005', message: 'token expired' }))
        return
      }
      if (req.headers.authorization !== 'JWT SYNTH_JWT_ADAPTER_1' || !String(req.headers.cookie || '').includes('cr_jwttoken=SYNTH_JWT_ADAPTER_1')) {
        res.writeHead(401, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ code: 'AD-002005', message: 'missing jwt or cookie' }))
        return
      }
      const parsedBody = body ? JSON.parse(body) : {}
      if (req.url === '/api/ct/web/jeopardy_race/race/9999aaaa/flag/' && req.method === 'POST') {
        cyberEventLog.push(`submit:${parsedBody.checkpoint_id}:${parsedBody.flag}`)
        const ok = String(parsedBody.flag).startsWith('DASCTF{ok')
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ code: 'AD-000000', data: { is_pass: ok, is_duplicate: false, score: ok ? 100 : 0 } }))
        return
      }
      if (req.url === '/api/ct/web/jeopardy_race/race/9999aaaa/scenes/' && req.method === 'POST') {
        cyberActiveStarts += 1
        cyberMaxConcurrentStarts = Math.max(cyberMaxConcurrentStarts, cyberActiveStarts)
        cyberEventLog.push(`start:${parsedBody.checkpoint_id}`)
        const assignedPort = cyberPortSeq++
        setTimeout(() => {
          cyberActiveStarts -= 1
          res.writeHead(201, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ code: 'AD-000000', data: { endpoint: `127.0.0.1:${assignedPort}` } }))
        }, cyberStartDelayMs)
        return
      }
      if (req.url === '/api/ct/web/jeopardy_race/race/9999aaaa/scenes/' && req.method === 'DELETE') {
        cyberStopCount += 1
        cyberEventLog.push(`stop:${parsedBody.checkpoint_id}`)
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ code: 'AD-000000', data: null }))
        return
      }
      res.writeHead(404)
      res.end('not found')
    })
  })

  try {
    // 12a. Multi-platform fingerprinter
    const fpCtfd = await detectPlatformFingerprint(ctfdMock.url)
    assert.equal(fpCtfd.family, 'ctfd')
    const fpGz = await detectPlatformFingerprint(gzMock.url)
    assert.equal(fpGz.family, 'gzctf')
    const fpCy = await detectPlatformFingerprint(`${cyberMock.url}/page/ct/contest/flag/9999aaaa/ContestPage`)
    assert.equal(fpCy.family, 'cyberrange')
    assert.equal(fpCy.contestIdHint, '9999aaaa')
    const fpGen = await detectPlatformFingerprint(genericMock.url)
    assert.equal(fpGen.family, 'generic')
    assert.equal(fpGen.scripts.some(s => s.endsWith('/static/main.js')), true)

    // 12b. Declarative submit classifier + origin pinning
    assert.equal(classifySubmitResponse({ status: 200, json: { data: { is_pass: true, score: 100 } } }, {}).outcome, 'accepted')
    assert.equal(classifySubmitResponse({ status: 200, json: { success: true, data: { status: 'incorrect' } } }, {}).outcome, 'rejected')
    assert.equal(classifySubmitResponse({ status: 401, json: { code: 'AD-002005' } }, {}).outcome, 'auth_expired')
    assert.throws(() => renderUrlTemplate('http://evil.example/steal', cyberMock.url, {}), /安全拦截/)

    // 12c. Cross-origin stripping for adapterAuth (JWT + Cookie)
    const crossRes = await submitFlagHttp({
      url: `http://127.0.0.1:${cdnPort}/dl/asset.bin`,
      method: 'GET',
      adapterAuth: { origin: cyberMock.url, headers: { Authorization: 'JWT SYNTH_JWT_ADAPTER_1' }, cookie: 'cr_jwttoken=SYNTH_JWT_ADAPTER_1' },
      timeoutMs: 5000,
    })
    assert.equal(crossRes.ok, true)
    assert.equal(cdnRequests.at(-1).authorization, undefined)
    assert.equal(cdnRequests.at(-1).cookie, undefined)

    // 12d. Fast-path encrypted adapter, concurrent 2-slot start, submit-before-stop rotation, dynamic slot expansion, priority, no_scene guard
    const fastHome = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-fast-home-'))
    const fastRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-fast-root-'))
    const savedEnvHome = process.env.DSH_HOME
    process.env.DSH_HOME = fastHome
    const fastAgents = new Map()
    const fastCtx = {
      agents: {
        get: (id) => fastAgents.get(id),
        list: () => [...fastAgents.values()],
      },
      workspaceRegistry: {
        list: () => [],
        create: async (p, title) => ({ id: `ws-${title}`, path: p }),
      },
      sessionController: {
        create: async ({ sessionId }) => {
          const ag = {
            id: sessionId,
            session: { id: sessionId },
            status: 'running', // Simulate agent0 BUSY during fast-path submit & containers!
            _msgs: [],
            followup(m) { this._msgs.push(m) },
            whenIdle: () => new Promise(() => {}),
            ctx: { tools: { register: () => () => {}, guard: () => () => {} } },
          }
          fastAgents.set(sessionId, ag)
          return { sessionId }
        },
        resolveAgent: async (id) => fastAgents.get(id) ? { agent: fastAgents.get(id) } : undefined,
      },
      sessionTitle: { rename: async () => {} },
      approval: { setPolicy: () => {} },
    }
    const fastCtrl = new CtfController(fastCtx)
    try {
      await fastCtrl.init(fastRoot)
      const platSid = crypto.randomUUID()
      const busyAgent0 = {
        id: platSid,
        session: { id: platSid },
        status: 'running', // agent0 intentionally BUSY!
        _tools: new Map(),
        _msgs: [],
        followup(m) { this._msgs.push(m) },
        whenIdle: () => new Promise(() => {}),
        ctx: { tools: { register: (t) => { busyAgent0._tools.set(t.name, t); return () => {} }, guard: () => () => {} } },
      }
      fastAgents.set(platSid, busyAgent0)
      fastCtrl.state.ctfImport = {
        phase: 'done',
        finished: true,
        platform: { url: `${cyberMock.url}/page/ct/contest/flag/9999aaaa/ContestPage`, account: 'jin', authType: 'password' },
        importId: 'imp_fast',
        importedCount: 4,
        publishedPlatformIds: ['p_web1', 'p_pwn1', 'p_web2', 'p_misc0'],
        skippedCount: 0,
        submitQueue: [],
        containerQueue: [],
        activeContainers: [],
        containerOp: null,
        submittingChallengeId: null,
        roles: { platform: { sessionId: platSid, label: '平台接入', title: 'CTF · 平台接入', status: 'running', tries: 0 } },
      }
      fastCtrl.assignRole(platSid, { kind: 'challenge-platform', label: '平台接入' })
      fastCtrl.attachRole(busyAgent0)
      assert.equal(busyAgent0._tools.has('ctf_platform_detect'), true)
      assert.equal(busyAgent0._tools.has('ctf_platform_save_adapter'), true)

      // Origin mismatch rejected
      await assert.rejects(() => busyAgent0._tools.get('ctf_platform_save_adapter').execute({ origin: 'http://evil.example', auth: { cookie: 'x=1' } }), /安全拦截/)

      // Save encrypted adapter (verify secret never written plaintext)
      const saveAdRes = JSON.parse(await busyAgent0._tools.get('ctf_platform_save_adapter').execute({
        platformFamily: 'cyberrange',
        contestId: '9999aaaa',
        auth: {
          headers: { Authorization: 'JWT SYNTH_JWT_ADAPTER_1' },
          cookie: 'cr_jwttoken=SYNTH_JWT_ADAPTER_1',
        },
        submit: {
          mode: 'http',
          urlTemplate: '/api/ct/web/jeopardy_race/race/{{contestId}}/flag/',
          method: 'POST',
          bodyTemplate: { checkpoint_id: '{{platformId}}', flag: '{{flag}}' },
          codePath: 'code',
          successCode: 'AD-000000',
          acceptRules: [{ path: 'data.is_pass', equals: true }],
          rejectRules: [{ path: 'data.is_pass', equals: false }],
        },
        container: {
          mode: 'http',
          start: {
            urlTemplate: '/api/ct/web/jeopardy_race/race/{{contestId}}/scenes/',
            method: 'POST',
            bodyTemplate: { checkpoint_id: '{{platformId}}' },
            endpointPaths: ['data.endpoint'],
          },
          stop: {
            urlTemplate: '/api/ct/web/jeopardy_race/race/{{contestId}}/scenes/',
            method: 'DELETE',
            bodyTemplate: { checkpoint_id: '{{platformId}}' },
          },
        },
      }))
      assert.equal(saveAdRes.ok, true)
      assert.equal(saveAdRes.adapter.fastSubmitReady, true)
      assert.equal(saveAdRes.adapter.fastContainerStartReady, true)
      assert.equal(saveAdRes.adapter.fastContainerStopReady, true)
      const encAdapterText = fs.readFileSync(path.join(fastRoot, '.ctf', 'secrets', 'adapter.enc.json'), 'utf8')
      assert.equal(encAdapterText.includes('SYNTH_JWT_ADAPTER_1'), false)

      // Set maxActiveContainers=2, autoSubmitFlag=true, autoManageContainers=true
      fastCtrl.updateSettings({ autoStartSolvers: false, autoManageContainers: true, autoSubmitFlag: true, maxActiveContainers: 2 })
      const cWeb1 = fastCtrl.createChallengeEntry({ title: 'Web1', categoryName: 'Web', description: 'web', needsRemote: true, source: 'platform', platformId: 'p_web1' })
      const cWeb2 = fastCtrl.createChallengeEntry({ title: 'Web2', categoryName: 'Web', description: 'web', needsRemote: true, source: 'platform', platformId: 'p_web2' })
      const cPwn1 = fastCtrl.createChallengeEntry({ title: 'Pwn1', categoryName: 'Pwn', description: 'pwn', needsRemote: true, source: 'platform', platformId: 'p_pwn1', attachments: [{ originalName: 'pwn1', buffer: Buffer.from('ELF') }] })
      const cMisc0 = fastCtrl.createChallengeEntry({ title: 'Misc0', categoryName: 'Misc', description: 'game', needsRemote: false, source: 'platform', platformId: 'p_misc0' })

      // needsRemote=false MUST NOT jam containerQueue!
      const miscReply = fastCtrl.ctfWaitForRemote(cMisc0.id, 'no attachment')
      assert.equal(miscReply.includes('with_scene=false'), true)
      assert.equal(fastCtrl.state.challenges[cMisc0.id].container.status, 'no_scene')
      assert.equal(fastCtrl.state.ctfImport.containerQueue.length, 0)

      // Enqueue cWeb1, cWeb2, then cPwn1 (with maxSlots=1 first to test smart priority!)
      fastCtrl.containerGraceMs = 50
      fastCtrl.updateSettings({ maxActiveContainers: 1 })
      fastCtrl.requestContainerAction(cWeb1.id, 'start', 'web1')
      // Wait for cWeb1 start to finish
      await new Promise(r => setTimeout(r, 220))
      assert.equal(fastCtrl.state.challenges[cWeb1.id].container.status, 'running')
      // Queue cWeb2 then cPwn1 while slot 1/1 is full -> cPwn1 MUST jump ahead of cWeb2!
      fastCtrl.requestContainerAction(cWeb2.id, 'start', 'web2')
      fastCtrl.requestContainerAction(cPwn1.id, 'start', 'pwn1 exploit ready')
      assert.equal(fastCtrl.state.ctfImport.containerQueue.length, 2)

      // Dynamically raise maxActiveContainers 1 -> 2: cPwn1 MUST start immediately (smart priority!)
      fastCtrl.updateSettings({ maxActiveContainers: 2 })
      await new Promise(r => setTimeout(r, 220))
      assert.equal(fastCtrl.state.challenges[cPwn1.id].container.status, 'running')
      assert.equal(fastCtrl.state.challenges[cWeb2.id].container.status, 'starting')

      // Test strict submit-before-stop rotation while agent0 is STILL BUSY!
      const fastEvents = []
      const unsubFast = fastCtrl.subscribeEvents(e => fastEvents.push(e))
      fastCtrl.ctfReportFlag(cWeb1.id, 'DASCTF{ok_fast_submit}', 'direct')
      // Immediately queue stop before submit finishes; fast-path MUST submit FIRST, THEN stop, THEN start cWeb2!
      await new Promise(r => setTimeout(r, 380))
      unsubFast()

      assert.equal(fastCtrl.state.challenges[cWeb1.id].status, 'solved')
      assert.equal(fastCtrl.state.challenges[cWeb1.id].container.status, 'stopped')
      assert.equal(fastCtrl.state.challenges[cWeb2.id].container.status, 'running')
      assert.equal(fastEvents.some(e => e.type === 'flag_found' && e.payload.kind === 'solved' && e.payload.source === 'fast-http' && String(e.payload.submissionMessage).includes('平台已接受')), true)
      const subIdx = cyberEventLog.findIndex(x => x.startsWith('submit:p_web1:'))
      const stopIdx = cyberEventLog.findIndex(x => x === 'stop:p_web1')
      const web2StartIdx = cyberEventLog.findIndex(x => x === 'start:p_web2')
      assert.equal(subIdx >= 0 && stopIdx > subIdx && web2StartIdx > stopIdx, true, `wrong rotation order: ${JSON.stringify(cyberEventLog)}`)

      // True 2-slot concurrent start check (reset with 2 fresh queued starts)
      cyberMaxConcurrentStarts = 0
      const cWeb3 = fastCtrl.createChallengeEntry({ title: 'Web3', categoryName: 'Web', description: 'w3', needsRemote: true, source: 'platform', platformId: 'p_web3' })
      const cWeb4 = fastCtrl.createChallengeEntry({ title: 'Web4', categoryName: 'Web', description: 'w4', needsRemote: true, source: 'platform', platformId: 'p_web4' })
      fastCtrl.updateSettings({ maxActiveContainers: 4 })
      fastCtrl.requestContainerAction(cWeb3.id, 'start', 'w3')
      fastCtrl.requestContainerAction(cWeb4.id, 'start', 'w4')
      await new Promise(r => setTimeout(r, 260))
      assert.equal(cyberMaxConcurrentStarts >= 2, true, `expected >=2 concurrent container starts, got ${cyberMaxConcurrentStarts}`)
      assert.equal(fastCtrl.state.challenges[cWeb3.id].container.status, 'running')
      assert.equal(fastCtrl.state.challenges[cWeb4.id].container.status, 'running')

      // Auth expired (401) -> gracefully marks adapter stale & falls back to agent0 without dropping flag!
      cyberReturn401 = true
      const cWeb5 = fastCtrl.createChallengeEntry({ title: 'Web5', categoryName: 'Web', description: 'w5', needsRemote: false, source: 'platform', platformId: 'p_web5' })
      fastCtrl.ctfReportFlag(cWeb5.id, 'DASCTF{ok_after_401}', 'test401')
      await new Promise(r => setTimeout(r, 150))
      assert.equal(fastCtrl.state.challenges[cWeb5.id].status, 'candidate')
      assert.equal(fastCtrl.state.challenges[cWeb5.id].candidateFlag, 'DASCTF{ok_after_401}')
      assert.equal(fastCtrl.readPlatformAdapter().auth.stale, true)
      assert.equal(fastCtrl.state.ctfImport.submitQueue.some(q => q.challengeId === cWeb5.id && q.forceAgentFallback === true), true)

      // Container watchdog recovery test
      fastCtrl.state.ctfImport.containerOp = { id: 'cnt_stale', challengeId: cWeb3.id, action: 'start', startedAt: new Date(Date.now() - 4 * 60 * 1000).toISOString() }
      fastCtrl.recoverStaleContainerOp()
      assert.equal(fastCtrl.state.ctfImport.containerOp, null)
      assert.equal(fastCtrl.state.challenges[cWeb3.id].container.status, 'error')
      assert.equal(cyberStopCount >= 1, true)
    } finally {
      fastCtrl.dispose()
      if (savedEnvHome === undefined) delete process.env.DSH_HOME
      else process.env.DSH_HOME = savedEnvHome
      fs.rmSync(fastHome, { recursive: true, force: true })
      fs.rmSync(fastRoot, { recursive: true, force: true })
    }

    // 12e. Static client.js regression checks (scrollbar DragHandle clearance, app-region, pointer-events, in-place alert upgrade, dynamic slot stepper)
    const clientJs = fs.readFileSync(path.join(PLUGIN_DIR, 'client.js'), 'utf8')
    assert.equal(clientJs.includes('margin-right:6px'), true)
    assert.equal(clientJs.includes('-webkit-app-region:no-drag'), true)
    assert.equal(clientJs.includes('pointer-events:none !important'), true)
    assert.equal(clientJs.includes('dsh-ctf-step-input'), true)
    assert.equal(clientJs.includes('dismissAllFlagAlerts'), true)
    assert.equal(clientJs.includes("ch.status === 'solved' && alert.kind !== 'solved'"), true)
    assert.equal(clientJs.includes('dsh-ctf-flag-msg'), true)

    // 13. Test v1.8.1-vanguard: Rust native core, zero-overhead rev short-circuit, /adapter/clear, 100x uiState() perf, & DSH-native UI
    const nativeInfo = getNativeEngineInfo()
    assert.equal(nativeInfo.available, true, 'dsh-ctf-core.exe must be compiled and available')
    assert.equal(nativeInfo.engine, 'rust-native')
    assert.equal(nativeInfo.bytes > 0 && nativeInfo.bytes < 512 * 1024, true, `unexpected binary size ${nativeInfo.bytes}`)

    const nativeVer = await runNativeJsonAsync(['version'])
    assert.equal(nativeVer?.ok, true)
    assert.equal(nativeVer?.version, '1.9.0-vanguard')

    const nativeCloud = await runNativeJsonAsync(['detect-cloud'])
    assert.equal(nativeCloud?.ok, true)
    assert.equal(nativeCloud?.engine, 'rust-native')
    assert.equal(typeof nativeCloud?.installed, 'boolean')
    assert.equal(Array.isArray(nativeCloud?.downloadDirs), true)

    // Verify pure-Rust FIPS 180-4 SHA-256 matches Node crypto bit-for-bit (empty, short, multi-block > 64B)
    const hashTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-hash-test-'))
    try {
      const fEmpty = path.join(hashTmpDir, 'empty.bin')
      const fShort = path.join(hashTmpDir, 'short.txt')
      const fMulti = path.join(hashTmpDir, 'multi.bin')
      const fPart = path.join(hashTmpDir, 'wip.zip.baiduyun.p.downloading')
      const bShort = Buffer.from('VANGUARD_RUST_SHA256_TEST')
      const bMulti = Buffer.alloc(1024 * 5 + 37)
      for (let i = 0; i < bMulti.length; i += 1) bMulti[i] = (i * 31 + 17) & 0xff
      fs.writeFileSync(fEmpty, Buffer.alloc(0))
      fs.writeFileSync(fShort, bShort)
      fs.writeFileSync(fMulti, bMulti)
      fs.writeFileSync(fPart, 'half')

      const hRes = await runNativeJsonAsync(['hash-magic', fEmpty, fShort, fMulti])
      assert.equal(hRes?.ok, true)
      assert.equal(hRes.files.length, 3)
      const shaNode = (b) => crypto.createHash('sha256').update(b).digest('hex')
      assert.equal(hRes.files[0].sha256, shaNode(Buffer.alloc(0)))
      assert.equal(hRes.files[1].sha256, shaNode(bShort))
      assert.equal(hRes.files[2].sha256, shaNode(bMulti))
      assert.equal(hRes.files[2].magicHex, bMulti.subarray(0, 64).toString('hex'))

      const scRes = await runNativeJsonAsync(['scan-downloads', '--dirs-json', JSON.stringify([hashTmpDir]), '--title', 'multi'])
      assert.equal(scRes?.ok, true)
      assert.equal(scRes.items.some(it => it.name.includes('downloading')), false)
      assert.equal(scRes.items.some(it => it.name === 'multi.bin' && it.matchesTitle === true), true)

      // Native file-tree test
      const ftRes = await runNativeJsonAsync(['file-tree', '--root', tmpRoot])
      assert.equal(ftRes?.ok, true)
      assert.equal(Array.isArray(ftRes.tree?.children), true)
      assert.equal(ftRes.tree.children.length, 3)
    } finally {
      fs.rmSync(hashTmpDir, { recursive: true, force: true })
    }

    // Performance regression test: 100 consecutive uiState() calls must finish < 250ms (0 reg.exe/wsl.exe spawn storm!)
    ctrl.uiState() // warm
    const perfStart = performance.now()
    for (let i = 0; i < 100; i += 1) ctrl.uiState()
    const perfMs = performance.now() - perfStart
    assert.equal(perfMs < 250, true, `100x uiState() too slow: ${perfMs.toFixed(1)}ms`)

    // Test GET /state?rev=<rev> short-circuit & POST /adapter/clear via real index.js handler
    let v17Handler = null
    const v17Cleanups = []
    applyPlugin({
      on: () => {},
      agents: mockCtx.agents,
      workspaceRegistry: mockCtx.workspaceRegistry,
      sessionController: mockCtx.sessionController,
      sessionTitle: mockCtx.sessionTitle,
      approval: mockCtx.approval,
      webServer: { register: ({ handler }) => { v17Handler = handler; return () => {} } },
      effect: (fn) => { const c = fn(); if (typeof c === 'function') v17Cleanups.push(c) },
    })
    const invokeApi = async (method, url, body = undefined) => {
      const req = Object.assign(new EventEmitter(), {
        method,
        url,
        async *[Symbol.asyncIterator]() {
          if (body !== undefined) yield Buffer.from(JSON.stringify(body))
        },
      })
      let out = ''
      const res = {
        headersSent: false,
        statusCode: 200,
        writeHead(st) { this.statusCode = st; this.headersSent = true },
        end(b) { out = String(b ?? '') },
      }
      await v17Handler(req, res)
      return { status: res.statusCode, text: out, json: JSON.parse(out) }
    }
    const rFull = await invokeApi('GET', '/ctf-plugin/api/state')
    assert.equal(rFull.status, 200)
    assert.equal(Boolean(rFull.json.rev), true)
    assert.equal(rFull.json.engine?.engine, 'rust-native')
    const rUnchanged = await invokeApi('GET', `/ctf-plugin/api/state?rev=${encodeURIComponent(rFull.json.rev)}`)
    assert.equal(rUnchanged.status, 200)
    assert.equal(rUnchanged.json.unchanged, true)
    assert.equal(rUnchanged.text.length < 100, true, `unchanged response too big: ${rUnchanged.text}`)
    const rClr = await invokeApi('POST', '/ctf-plugin/api/adapter/clear', {})
    assert.equal(rClr.status, 200)
    assert.notEqual(rClr.json.rev, rFull.json.rev)
    const rAfter = await invokeApi('GET', `/ctf-plugin/api/state?rev=${encodeURIComponent(rFull.json.rev)}`)
    assert.equal(rAfter.json.unchanged, undefined)
    assert.equal(rAfter.json.initialized, true)
    for (const c of v17Cleanups) c()

    // Static v1.7.0 client.js UI & event-driven sync checks
    assert.equal(clientJs.includes('function SettingsDialog('), true)
    assert.equal(clientJs.includes('data.unchanged === true'), true)
    assert.equal(clientJs.includes('15000'), true)
    assert.equal(clientJs.includes('function FlagIcon('), true)
    assert.equal(clientJs.includes('function SlidersIcon('), true)
    assert.equal(clientJs.includes('function ContainerIcon('), true)
    assert.equal(clientJs.includes('function KeyIcon('), true)
    assert.equal(clientJs.includes('function CloudIcon('), true)
    assert.equal(clientJs.includes('function ServerIcon('), true)
    console.error(`[perf] 100x uiState() = ${perfMs.toFixed(1)}ms | rust_bin = ${nativeInfo.bytes}B | unchanged_bytes = ${rUnchanged.text.length}B`)

    // 14. Test v1.8.0-vanguard: DSH model catalog read, role/global switch, 429 error detect/resume, auto-failover & sidebar one-click start/stop
    const mHome = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-m18-home-'))
    const mRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-m18-root-'))
    const savedHome18 = process.env.DSH_HOME
    process.env.DSH_HOME = mHome
    try {
      let defaultSel = { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' }
      const savedDefaults = []
      const modelAgents = new Map()
      const coldSessions = new Map()
      const observedLogs = new Map()
      let observedCount = 0
      let disposedCount = 0
      const probeBehavior = new Map()
      const orderTrace = []
      const makeMockAgent = (id, initialSel = { ...defaultSel }, { cold = false } = {}) => {
        let cur = { ...initialSel }
        const ag = {
          id,
          status: 'idle',
          session: { id, log: [] },
          followups: [],
          selects: [],
          canceled: 0,
          model: {
            current: () => ({ ...cur }),
            select: (sel) => { orderTrace.push(`select:${id}:${sel.model}`); cur = { ...sel }; ag.selects.push({ ...sel }) },
          },
          followup: (msg) => { orderTrace.push(`followup:${id}`); ag.followups.push(msg?.content?.[0]?.text || '') },
          cancel: () => { orderTrace.push(`cancel:${id}`); ag.canceled += 1; ag.status = 'idle' },
          whenIdle: async () => { orderTrace.push(`whenIdle:${id}`) },
          ctx: { tools: { register: () => () => {}, guard: () => () => {} } },
        }
        if (cold) coldSessions.set(id, ag)
        else modelAgents.set(id, ag)
        return ag
      }
      const catalogData = {
        agent: [
          { id: 'deepseek-v4.1-flash', name: 'deepseek-v4.1-flash', contextWindow: 1000000, efforts: [{ id: 'low', name: 'low' }, { id: 'max', name: 'max' }], defaultEffort: 'max' },
          { id: 'kimi-k3.2-flash', name: 'kimi-k3.2-flash', contextWindow: 256000, efforts: [] },
        ],
        info: [
          { id: 'deepseek-v4-pro', name: 'deepseek-v4-pro', contextWindow: 1000000, efforts: [{ id: 'high', name: 'high' }, { id: 'max', name: 'max' }], defaultEffort: 'high' },
        ],
      }
      const mockLlm = {
        listProviders: () => [
          { id: 'agent', name: 'Agent Hub' },
          { id: 'info', name: 'Infer API' },
          { id: 'emptyprov', name: 'Empty Provider' },
        ],
        listModels: async (pid) => (catalogData[pid] || []).map(m => ({ provider: pid, id: m.id, name: m.name, inputModalities: ['text'] })),
        resolveModelInfo: async (pid, mid) => {
          const m = (catalogData[pid] || []).find(x => x.id === mid)
          if (!m) throw new Error('model not found')
          return {
            provider: pid, id: mid, name: m.name,
            context: { contextWindow: m.contextWindow },
            ...(m.efforts.length ? { reasoning: { efforts: m.efforts, defaultEffort: m.defaultEffort } } : {}),
          }
        },
        resolveCallConfig: async (cfg) => {
          const m = (catalogData[cfg.provider] || []).find(x => x.id === cfg.model)
          if (!m) throw Object.assign(new Error('model not found'), { code: 'MODEL_NOT_FOUND' })
          if (cfg.reasoningEffort && !m.efforts.some(e => e.id === cfg.reasoningEffort)) {
            throw Object.assign(new Error(`model "${cfg.model}" does not support reasoning effort "${cfg.reasoningEffort}"`), { code: 'UNSUPPORTED_REASONING_EFFORT' })
          }
          return { ...cfg }
        },
        prepareCall: async (cfg) => ({
          config: { ...cfg },
          stream: async function* () {
            const k = `${cfg.provider}/${cfg.model}`
            const behavior = probeBehavior.get(k) || { ok: true, text: 'OK' }
            if (behavior.ok) {
              yield { type: 'text-delta', index: 0, text: behavior.text || 'OK' }
              yield { type: 'finish', reason: { kind: 'completed' } }
            } else {
              yield { type: 'finish', reason: { kind: 'error', failure: behavior.failure } }
            }
          },
        }),
      }
      const mockDefModel = {
        currentSelection: () => ({ ...defaultSel }),
        saveSelection: async (next) => { defaultSel = { ...next }; savedDefaults.push({ ...next }) },
      }
      const mockSessionQuery = {
        observeSession: async (sid) => {
          const events = observedLogs.get(sid)
          if (!events) throw Object.assign(new Error('not found'), { code: 'SESSION_QUERY_SESSION_NOT_FOUND' })
          observedCount += 1
          let disposed = false
          return {
            events,
            projections: {},
            [Symbol.dispose]() {
              if (!disposed) {
                disposed = true
                disposedCount += 1
              }
            },
          }
        },
      }
      const eventHandlers = {}
      const mCtx = {
        on: (name, fn) => { (eventHandlers[name] ||= []).push(fn); return () => {} },
        get: (name) => name === 'llm' ? mockLlm : (name === 'agentDefaultModel' ? mockDefModel : (name === 'sessionQuery' ? mockSessionQuery : undefined)),
        llm: mockLlm,
        agentDefaultModel: mockDefModel,
        sessionQuery: mockSessionQuery,
        agents: {
          get: (id) => modelAgents.get(id),
          list: () => [...modelAgents.values()],
        },
        workspaceRegistry: {
          list: () => [],
          create: async (p, title) => ({ id: `ws-${title}`, path: p }),
        },
        sessionController: {
          create: async ({ sessionId }) => {
            if (!modelAgents.has(sessionId)) makeMockAgent(sessionId)
            return { sessionId }
          },
          resolveAgent: async (sessionId) => ({ agent: modelAgents.get(sessionId) || coldSessions.get(sessionId) }),
        },
        sessionTitle: { rename: async () => {} },
        approval: { setPolicy: () => {} },
        webServer: { register: ({ handler }) => { mCtx._handler = handler; return () => {} } },
        effect: (fn) => { const c = fn(); if (typeof c === 'function') mCtx._cleanups.push(c) },
        _cleanups: [],
        _handler: null,
      }
      applyPlugin(mCtx)
      const callM = async (method, url, body = undefined) => {
        const req = Object.assign(new EventEmitter(), {
          method,
          url,
          async *[Symbol.asyncIterator]() {
            if (body !== undefined) yield Buffer.from(JSON.stringify(body))
          },
        })
        let out = ''
        const res = {
          headersSent: false,
          statusCode: 200,
          writeHead(st) { this.statusCode = st; this.headersSent = true },
          end(b) { out = String(b ?? '') },
        }
        await mCtx._handler(req, res)
        return { status: res.statusCode, json: JSON.parse(out) }
      }
      const rInit18 = await callM('POST', '/ctf-plugin/api/init', { root: mRoot })
      assert.equal(rInit18.status, 200)

      // 14a. Catalog discovery
      const rCat = await callM('GET', '/ctf-plugin/api/models/catalog?fresh=1')
      assert.equal(rCat.status, 200)
      assert.equal(rCat.json.available, true)
      assert.equal(rCat.json.providers.length, 2)
      assert.equal(rCat.json.flatModels.length, 3)
      assert.equal(rCat.json.defaultSelection.model, 'deepseek-v4.1-flash')
      const kMeta = rCat.json.flatModels.find(m => m.id === 'kimi-k3.2-flash')
      assert.equal(Array.isArray(kMeta.reasoningEfforts) && kMeta.reasoningEfforts.length === 0, true)

      // Create two challenges
      const rCh1 = await callM('POST', '/ctf-plugin/api/challenge/create', { category: 'Crypto', title: 'm18-a', description: 'test a' })
      const rCh2 = await callM('POST', '/ctf-plugin/api/challenge/create', { category: 'Web', title: 'm18-b', description: 'test b' })
      assert.equal(rCh1.status, 200)
      assert.equal(rCh2.status, 200)
      await new Promise(r => setTimeout(r, 120))
      const ch1 = rCh2.json.challenges.find(c => c.title === 'm18-a')
      const ch2 = rCh2.json.challenges.find(c => c.title === 'm18-b')
      assert.equal(Boolean(ch1?.solverSessionId && ch2?.solverSessionId), true)
      const ag1 = modelAgents.get(ch1.solverSessionId)
      const ag2 = modelAgents.get(ch2.solverSessionId)
      assert.equal(Boolean(ag1 && ag2), true)
      const initFollowups1 = ag1.followups.length

      // 14b. Global unified switch drops unsupported reasoningEffort safely & syncs DSH default
      const rCfg = await callM('POST', '/ctf-plugin/api/models/config', {
        mode: 'unified',
        unified: { provider: 'agent', model: 'kimi-k3.2-flash', reasoningEffort: 'max' },
        syncDshDefault: true,
        applyToActive: true,
      })
      assert.equal(rCfg.status, 200)
      assert.equal(rCfg.json.appliedCount >= 2, true)
      assert.equal(ag1.model.current().model, 'kimi-k3.2-flash')
      assert.equal(ag1.model.current().reasoningEffort, undefined)
      assert.equal(savedDefaults.length >= 1 && savedDefaults[savedDefaults.length - 1].model, 'kimi-k3.2-flash')

      // 14b2. per_role mode updates solver role independently
      const rRole = await callM('POST', '/ctf-plugin/api/models/config', {
        mode: 'per_role',
        roles: { solver: { provider: 'info', model: 'deepseek-v4-pro', reasoningEffort: 'high' } },
        syncDshDefault: false,
        applyToActive: true,
      })
      assert.equal(rRole.status, 200)
      assert.equal(ag1.model.current().provider, 'info')
      assert.equal(ag1.model.current().model, 'deepseek-v4-pro')
      assert.equal(ag1.model.current().reasoningEffort, 'high')

      // 14c. Trigger 429 routing_cooldown turn/end error -> detected & resumed on switch without duplicating initial prompt
      const emitTurnEnd = (sid, reason) => {
        for (const fn of (eventHandlers['session/event'] || [])) {
          fn({ id: sid }, { type: 'turn/end', data: { reason } })
        }
      }
      emitTurnEnd(ch1.solverSessionId, {
        kind: 'error',
        error: {
          code: 'RATE_LIMIT',
          status: 429,
          providerRetryAfterMs: 297000,
          message: '429: {"code":"routing_cooldown","message":"当前路由对象处于冷却期"}',
        },
      })
      const rStErr = await callM('GET', '/ctf-plugin/api/state')
      const errCh1 = rStErr.json.challenges.find(c => c.id === ch1.id)
      assert.equal(errCh1.modelError?.category, 'rate_limit')
      assert.equal(errCh1.modelError?.status, 429)
      assert.equal(rStErr.json.models?.errorCount, 1)

      const rRec = await callM('POST', '/ctf-plugin/api/models/resume-errored', {
        selection: { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' },
      })
      assert.equal(rRec.status, 200)
      assert.equal(rRec.json.resumedCount >= 1, true)
      const recCh1 = rRec.json.challenges.find(c => c.id === ch1.id)
      assert.equal(recCh1.modelError, null)
      assert.equal(ag1.model.current().model, 'deepseek-v4.1-flash')
      assert.equal(ag1.followups.length, initFollowups1 + 1)
      assert.equal(ag1.followups[ag1.followups.length - 1].includes('不要重复已完成步骤'), true)

      // 14d. Auto-failover chain on 429 error switches to backup model automatically (bounded)
      const rFoCfg = await callM('POST', '/ctf-plugin/api/models/config', {
        mode: 'unified',
        unified: { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' },
        autoFailover: true,
        fallbackModels: [
          { provider: 'agent', model: 'kimi-k3.2-flash' },
          { provider: 'info', model: 'deepseek-v4-pro', reasoningEffort: 'high' },
        ],
        syncDshDefault: false,
        applyToActive: false,
      })
      assert.equal(rFoCfg.status, 200)
      const prevF2 = ag2.followups.length
      emitTurnEnd(ch2.solverSessionId, {
        kind: 'error',
        error: { code: 'RATE_LIMIT', status: 429, message: '429 routing_cooldown' },
      })
      await new Promise(r => setTimeout(r, 120))
      assert.equal(ag2.model.current().model, 'kimi-k3.2-flash')
      assert.equal(ag2.followups.length, prevF2 + 1)
      const stAfterFo = await callM('GET', '/ctf-plugin/api/state')
      assert.equal(stAfterFo.json.challenges.find(c => c.id === ch2.id).failoverCount, 1)

      // 14e. One-click start-all resumes stalled/errored solving challenges; stop-all pauses running ones
      ag1.status = 'running'
      ag2.status = 'idle'
      emitTurnEnd(ch2.solverSessionId, { kind: 'completed' })
      const rStopAll = await callM('POST', '/ctf-plugin/api/challenge/stop-all', {})
      assert.equal(rStopAll.status, 200)
      assert.equal(rStopAll.json.stopped >= 1, true)
      assert.equal(rStopAll.json.challenges.find(c => c.id === ch1.id).status, 'paused')
      const beforeStartAllF1 = ag1.followups.length
      const rStartAll = await callM('POST', '/ctf-plugin/api/challenge/start-all', {})
      assert.equal(rStartAll.status, 200)
      assert.equal(rStartAll.json.started >= 2, true)
      await new Promise(r => setTimeout(r, 120))
      assert.equal(ag1.followups.length, beforeStartAllF1 + 1)
      assert.equal(ag1.followups[ag1.followups.length - 1].includes('继续推进解题'), true)

      // Static UI checks for direct 一键开始 / 一键结束 + ModelControlDialog
      assert.equal(clientJs.includes('一键开始'), true)
      assert.equal(clientJs.includes('一键结束'), true)
      assert.equal(clientJs.includes('dsh-ctf-batch-row'), true)
      assert.equal(clientJs.includes('dsh-ctf-model-strip'), true)
      assert.equal(clientJs.includes('function ModelControlDialog('), true)
      assert.equal(clientJs.includes('/models/catalog'), true)
      assert.equal(clientJs.includes('/models/switch-challenge'), true)

      // 14f. v1.8.1-vanguard polish & race-condition regressions
      // (i) start_stop_race_guard: pausing mid-ensureAgentSession keeps status=paused and sends zero extra followups
      let releaseCreate = null
      const origCreate = mCtx.sessionController.create
      mCtx.sessionController.create = async (args) => {
        if (releaseCreate === null) {
          await new Promise(resolve => { releaseCreate = resolve })
        }
        return origCreate(args)
      }
      const rRaceCh = await callM('POST', '/ctf-plugin/api/challenge/create', { category: 'Misc', title: 'race-guard', description: 'slow start' })
      assert.equal(rRaceCh.status, 200)
      const raceCh = rRaceCh.json.challenges.find(c => c.title === 'race-guard')
      assert.equal(Boolean(raceCh?.id), true)
      await new Promise(r => setTimeout(r, 40))
      const rStopRace = await callM('POST', '/ctf-plugin/api/challenge/stop', { challengeId: raceCh.id })
      assert.equal(rStopRace.status, 200)
      assert.equal(rStopRace.json.challenges.find(c => c.id === raceCh.id).status, 'paused')
      if (typeof releaseCreate === 'function') releaseCreate()
      await new Promise(r => setTimeout(r, 80))
      mCtx.sessionController.create = origCreate
      const rAfterRace = await callM('GET', '/ctf-plugin/api/state')
      const raceAfter = rAfterRace.json.challenges.find(c => c.id === raceCh.id)
      assert.equal(raceAfter.status, 'paused')
      const raceAg = modelAgents.get(raceCh.solverSessionId)
      assert.equal((raceAg?.followups?.length ?? 0), 0)

      // (ii) failed_model_no_bounce: model #0 fails -> #1 -> #1 fails -> #2 (never bounces back to #0 or #1)
      catalogData.info.push({ id: 'deepseek-v4-mini', name: 'deepseek-v4-mini', contextWindow: 256000, efforts: [] })
      await callM('POST', '/ctf-plugin/api/models/config', {
        mode: 'unified',
        unified: { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' },
        autoFailover: true,
        fallbackModels: [
          { provider: 'agent', model: 'kimi-k3.2-flash' },
          { provider: 'info', model: 'deepseek-v4-pro', reasoningEffort: 'high' },
          { provider: 'info', model: 'deepseek-v4-mini' },
        ],
        clearOverrides: true,
        syncDshDefault: false,
        applyToActive: true,
      })
      emitTurnEnd(ch2.solverSessionId, { kind: 'error', error: { code: 'RATE_LIMIT', status: 429, message: '429 cooling' } })
      await new Promise(r => setTimeout(r, 80))
      assert.equal(ag2.model.current().model, 'kimi-k3.2-flash')
      // Confirm 14c's 297s cooldown on 'info' is still tracked; a healthy probe clears it so failover proceeds to 'info'
      const preProbeHealth = await callM('GET', '/ctf-plugin/api/state')
      assert.equal(preProbeHealth.json.models?.providerHealth?.info?.status, 'cooldown')
      probeBehavior.set('info/deepseek-v4-pro', { ok: true, text: 'OK' })
      await callM('POST', '/ctf-plugin/api/models/probe', { selection: { provider: 'info', model: 'deepseek-v4-pro', reasoningEffort: 'high' } })
      emitTurnEnd(ch2.solverSessionId, { kind: 'error', error: { code: 'RATE_LIMIT', status: 429, message: '429 cooling 2' } })
      await new Promise(r => setTimeout(r, 80))
      assert.equal(ag2.model.current().model, 'deepseek-v4-pro')
      emitTurnEnd(ch2.solverSessionId, { kind: 'completed' })

      // (iii) agent0_auto_failover: platform role hitting 429 switches to backup model and resumes
      const pSid = 'agent0-test-session'
      const pAg = makeMockAgent(pSid, { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' })
      // Seed ctfImport role directly on the live state file via controller import or start
      const rImp = await callM('POST', '/ctf-plugin/api/challenge/import/start', { url: 'http://127.0.0.1:9999', account: 'u', password: 'p' })
      assert.equal(rImp.status, 200)
      const pRealSid = rImp.json.ctfImport?.sessionId
      assert.equal(Boolean(pRealSid), true)
      await new Promise(r => setTimeout(r, 60))
      const pRealAg = modelAgents.get(pRealSid)
      assert.equal(Boolean(pRealAg), true)
      const pPrevF = pRealAg.followups.length
      emitTurnEnd(pRealSid, { kind: 'error', error: { code: 'RATE_LIMIT', status: 429, message: '429 agent0 cooling' } })
      await new Promise(r => setTimeout(r, 100))
      assert.equal(pRealAg.model.current().model, 'kimi-k3.2-flash')
      assert.equal(pRealAg.followups.length, pPrevF + 1)
      const stAfterPlatFo = await callM('GET', '/ctf-plugin/api/state')
      assert.equal(stAfterPlatFo.json.ctfImport.modelError, null)
      void pAg

      // (iv) interrupt_running_model_switch: cancels running solver, clears override, applies new model, resumes
      await callM('POST', '/ctf-plugin/api/models/switch-challenge', {
        challengeId: ch1.id,
        selection: { provider: 'info', model: 'deepseek-v4-pro', reasoningEffort: 'high' },
        resume: false,
      })
      ag1.status = 'running'
      const prevCancel1 = ag1.canceled
      const prevF1 = ag1.followups.length
      const rIntr = await callM('POST', '/ctf-plugin/api/models/config', {
        mode: 'unified',
        unified: { provider: 'info', model: 'deepseek-v4-mini' },
        clearOverrides: true,
        interruptRunning: true,
        syncDshDefault: false,
        applyToActive: true,
      })
      assert.equal(rIntr.status, 200)
      assert.equal(ag1.canceled > prevCancel1, true)
      assert.equal(ag1.model.current().model, 'deepseek-v4-mini')
      assert.equal(rIntr.json.challenges.find(c => c.id === ch1.id).modelOverride, null)
      assert.equal(ag1.followups.length, prevF1 + 1)

      // (v) ui_polish_guards: stale statusFilter reset, error stage/tone, clearOverrides/interruptRunning, single .dsh-ctf-step-input CSS rule, native_core fallback version
      assert.equal(clientJs.includes("statusFilter === 'errored' && erroredCount === 0"), true)
      assert.equal(clientJs.includes('模型异常 · 待切换'), true)
      assert.equal(clientJs.includes('clearOverrides'), true)
      assert.equal(clientJs.includes('interruptRunning'), true)
      assert.equal((clientJs.match(/\.dsh-ctf-step-input \{/g) || []).length, 1)
      const ncJs = fs.readFileSync(path.join(PLUGIN_DIR, 'lib', 'native_core.js'), 'utf8')
      assert.equal(ncJs.includes('1.7.0-vanguard'), false)
      assert.equal(ncJs.includes('1.9.0-vanguard'), true)

      // 14g. v1.9.0-vanguard real-DSH overhaul regressions
      // (i) inject declares llm & agentDefaultModel; safeGetService never throws on strict Cordis proxy
      assert.equal(pluginInject.includes('llm'), true)
      assert.equal(pluginInject.includes('agentDefaultModel'), true)
      const strictProxy = new Proxy({}, {
        get(_t, prop) {
          if (prop === 'get') return () => undefined
          throw new Error(`cannot get property "${String(prop)}" without inject`)
        },
      })
      assert.equal(safeGetService(strictProxy, 'llm'), null)
      assert.equal(safeGetService(strictProxy, 'agentDefaultModel'), null)
      assert.equal(safeGetService(strictProxy, 'sessionQuery'), null)
      // Empty 0-model provider is separated cleanly into emptyProviders
      assert.equal((rCat.json.emptyProviders || []).some(p => p.id === 'emptyprov'), true)

      // (ii) Cold/paused session inspection via sessionQuery (with zero lease leaks!)
      const coldChRes = await callM('POST', '/ctf-plugin/api/challenge/create', {
        category: 'Pwn',
        title: 'cold-hist',
        description: 'cold test',
      })
      const coldCh = coldChRes.json.challenges.find(c => c.title === 'cold-hist')
      await new Promise(r => setTimeout(r, 80))
      const coldSid = coldCh.solverSessionId
      const coldAg = modelAgents.get(coldSid)
      modelAgents.delete(coldSid)
      coldSessions.set(coldSid, coldAg)
      const nowMs = Date.now()
      const futureResetMs = nowMs + 180000
      observedLogs.set(coldSid, [
        { type: 'turn/start', time: nowMs - 20000, data: { turn: 1 } },
        { type: 'user/message', time: nowMs - 19000, data: { source: { kind: 'user' } } },
        { type: 'request/header', time: nowMs - 18000, data: { header: { config: { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' } } } },
        { type: 'turn/end', time: nowMs - 5000, data: { reason: { kind: 'error', error: { code: 'RATE_LIMIT', status: 429, message: `429: {"code":"routing_cooldown","reset_at":${futureResetMs}}` } } } },
      ])
      const rInsp = await callM('POST', '/ctf-plugin/api/models/inspect-sessions', {})
      assert.equal(rInsp.status, 200)
      assert.equal(observedCount > 0, true)
      assert.equal(disposedCount, observedCount)
      const inspCold = rInsp.json.challenges.find(c => c.id === coldCh.id)
      assert.equal(inspCold.currentModel?.provider, 'agent')
      assert.equal(inspCold.currentModel?.model, 'deepseek-v4.1-flash')
      assert.equal(inspCold.modelError?.category, 'rate_limit')
      assert.equal(rInsp.json.models?.providerHealth?.agent?.status, 'cooldown')
      assert.equal(rInsp.json.engine?.pluginVersion, '1.10.0-vanguard')

      // (iii) follow_dsh mode updates BOTH live and cold pinned sessions when dshDefault changes
      const rFollow = await callM('POST', '/ctf-plugin/api/models/config', {
        mode: 'follow_dsh',
        dshDefault: { provider: 'info', model: 'deepseek-v4-pro', reasoningEffort: 'high' },
        clearOverrides: true,
        applyToActive: true,
        syncDshDefault: true,
      })
      assert.equal(rFollow.status, 200)
      assert.equal(rFollow.json.appliedCold >= 1, true)
      assert.equal(rFollow.json.appliedLive >= 1, true)
      assert.equal(defaultSel.provider, 'info')
      assert.equal(coldAg.model.current().provider, 'info')
      assert.equal(coldAg.model.current().model, 'deepseek-v4-pro')
      assert.equal(ag1.model.current().provider, 'info')

      // (iv) scope: 'provider' migrates ONLY sessions on fromProvider
      await callM('POST', '/ctf-plugin/api/models/switch-challenge', {
        challengeId: coldCh.id,
        selection: { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' },
        resume: false,
      })
      const rMig = await callM('POST', '/ctf-plugin/api/models/config', {
        mode: 'unified',
        unified: { provider: 'info', model: 'deepseek-v4-mini' },
        scope: 'provider',
        fromProvider: 'agent',
        applyToActive: true,
        syncDshDefault: false,
      })
      assert.equal(rMig.status, 200)
      assert.equal(coldAg.model.current().model, 'deepseek-v4-mini')
      assert.equal(ag1.model.current().model, 'deepseek-v4-pro')

      // (v) POST /models/probe real ok & 401 failure classification
      probeBehavior.set('info/deepseek-v4-pro', { ok: true, text: 'OK' })
      probeBehavior.set('agent/deepseek-v4.1-flash', { ok: false, failure: { code: 'AUTH', status: 401, message: '401 WorkBuddy invalid JSON' } })
      const rProbe = await callM('POST', '/ctf-plugin/api/models/probe', {
        selections: [
          { provider: 'info', model: 'deepseek-v4-pro', reasoningEffort: 'high' },
          { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' },
        ],
      })
      assert.equal(rProbe.status, 200)
      assert.equal(rProbe.json.results.length, 2)
      assert.equal(rProbe.json.results[0].ok, true)
      assert.equal(rProbe.json.results[1].ok, false)
      assert.equal(rProbe.json.results[1].error.category, 'auth_or_quota')
      assert.equal(rProbe.json.summary.probeResults['info/deepseek-v4-pro'].ok, true)
      assert.equal(rProbe.json.summary.providerHealth.info.status, 'ok')
      assert.equal(['error', 'cooldown'].includes(rProbe.json.summary.providerHealth.agent.status), true)
      assert.equal(rProbe.json.summary.providerHealth.agent.httpStatus, 401)
      assert.equal(rProbe.json.summary.providerHealth.agent.category, 'auth_or_quota')

      // (vi) request/header updates lastModel live & llm/retry triggers proactive ordered cancel->whenIdle->select->followup
      for (const fn of (eventHandlers['session/event'] || [])) {
        fn({ id: coldSid }, { type: 'request/header', data: { header: { config: { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' } } } })
      }
      const rHdr = await callM('GET', '/ctf-plugin/api/state')
      assert.equal(rHdr.json.challenges.find(c => c.id === coldCh.id).currentModel?.provider, 'agent')
      assert.equal(rHdr.json.challenges.find(c => c.id === coldCh.id).currentModel?.model, 'deepseek-v4.1-flash')
      assert.equal(rHdr.json.challenges.find(c => c.id === coldCh.id).modelRetry, null)

      await callM('POST', '/ctf-plugin/api/models/config', {
        mode: 'unified',
        unified: { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' },
        autoFailover: true,
        fallbackModels: [{ provider: 'info', model: 'deepseek-v4-pro', reasoningEffort: 'high' }],
        clearOverrides: true,
        syncDshDefault: false,
        applyToActive: true,
      })
      ag1.status = 'running'
      orderTrace.length = 0
      for (const fn of (eventHandlers['session/event'] || [])) {
        fn({ id: ch1.solverSessionId }, {
          type: 'llm/retry',
          data: {
            provider: 'agent',
            retry: 1,
            maxRetries: 5,
            delayMs: 60000,
            failure: { code: 'RATE_LIMIT', status: 429, message: '429 routing_cooldown' },
          },
        })
      }
      await new Promise(r => setTimeout(r, 120))
      assert.equal(ag1.model.current().provider, 'info')
      assert.equal(ag1.model.current().model, 'deepseek-v4-pro')
      const idxCancel = orderTrace.indexOf(`cancel:${ch1.solverSessionId}`)
      const idxIdle = orderTrace.indexOf(`whenIdle:${ch1.solverSessionId}`)
      const idxSelect = orderTrace.indexOf(`select:${ch1.solverSessionId}:deepseek-v4-pro`)
      const idxFollow = orderTrace.indexOf(`followup:${ch1.solverSessionId}`)
      assert.equal(idxCancel >= 0 && idxCancel < idxIdle && idxIdle < idxSelect && idxSelect < idxFollow, true)

      // (vii) POST /models/switch-challenge with target: 'platform' switches agent0 directly
      const rPlatSw = await callM('POST', '/ctf-plugin/api/models/switch-challenge', {
        target: 'platform',
        selection: { provider: 'info', model: 'deepseek-v4-mini' },
        resume: true,
      })
      assert.equal(rPlatSw.status, 200)
      assert.equal(pRealAg.model.current().model, 'deepseek-v4-mini')

      // (viii) classifyLlmFailure extracts embedded reset_at ms timestamp accurately
      const parsed429 = classifyLlmFailure({ code: 'RATE_LIMIT', status: 429, message: `429: {"code":"routing_cooldown","reset_at":${nowMs + 120000}}` }, 'fail', { referenceTimeMs: nowMs })
      assert.equal(parsed429.category, 'rate_limit')
      assert.equal(parsed429.cooldownUntilMs, nowMs + 120000)

      // (ix) Client UI guards for v1.10.0-vanguard
      assert.equal(clientJs.includes('1.10.0-vanguard'), true)
      assert.equal(clientJs.includes('/models/probe'), true)
      assert.equal(clientJs.includes('dsh-ctf-version-warn'), true)
      assert.equal(clientJs.includes('dsh-ctf-sess-table'), true)
      assert.equal(clientJs.includes('model_retry'), true)
      assert.equal(clientJs.includes('全员切模型并续跑异常会话'), true)
      assert.equal(clientJs.includes('主控暂停'), true)
      for (const c of mCtx._cleanups) c()
    } finally {
      if (savedHome18 === undefined) delete process.env.DSH_HOME
      else process.env.DSH_HOME = savedHome18
      fs.rmSync(mHome, { recursive: true, force: true })
      fs.rmSync(mRoot, { recursive: true, force: true })
    }

    // 19. Test v1.10.0-vanguard: inferred container templates, quota retry, zombie cleanup, already_solved sync,
    //     agent0 circuit breaker, wakeSession model sync, full-roster resumeErrored, enhanced startAll, & debounce
    {
      // (a) inferDefaultContainerConfig + partial sanitizeAdapterConfig merge
      const crSubmit = {
        mode: 'http',
        urlTemplate: '/api/ct/web/jeopardy_race/race/abc12345def67890/flag/',
        method: 'POST',
        bodyTemplate: { checkpoint_id: '{{platformId}}', flag: '{{flag}}' },
      }
      const inferredCr = inferDefaultContainerConfig('cyberrange', crSubmit, '')
      assert.equal(inferredCr?.mode, 'http')
      assert.equal(inferredCr?.inferred, true)
      assert.equal(inferredCr?.status?.connectionUrlTemplate, '/api/ct/public/service/scene/{{sceneInstId}}/connection/')
      assert.equal(inferDefaultContainerConfig('generic', { mode: 'http', urlTemplate: '/submit' }, ''), null)

      const sanitizedCr = sanitizeAdapterConfig({
        platformFamily: 'cyberrange',
        auth: { headers: { Authorization: 'JWT TOK' } },
        submit: crSubmit,
      }, 'http://127.0.0.1:9999')
      assert.equal(sanitizedCr.contestId, 'abc12345def67890')
      assert.equal(sanitizedCr.container.mode, 'http')
      assert.equal(sanitizedCr.container.inferred, true)

      const gzInferred = sanitizeAdapterConfig({
        platformFamily: 'gzctf',
        contestId: '42',
        auth: { cookie: 'GZCTF_Token=abc' },
        submit: { mode: 'http', urlTemplate: '/api/game/42/challenges/{{platformId}}', method: 'POST', bodyTemplate: { flag: '{{flag}}' } },
      }, 'http://127.0.0.1:9999')
      assert.equal(gzInferred.container.start.urlTemplate, '/api/game/{{contestId}}/challenges/{{platformId}}/container')

      // Partial container merge must NOT drop submit or auth
      const mergedCr = sanitizeAdapterConfig({
        container: { mode: 'http', stop: { urlTemplate: '/api/ct/web/jeopardy_race/race/{{contestId}}/custom-stop/', method: 'POST' } },
      }, 'http://127.0.0.1:9999', sanitizedCr)
      assert.equal(mergedCr.submit.mode, 'http')
      assert.equal(mergedCr.auth.headers.Authorization, 'JWT TOK')
      assert.equal(mergedCr.container.stop.urlTemplate, '/api/ct/web/jeopardy_race/race/{{contestId}}/custom-stop/')
      assert.equal(mergedCr.container.start.urlTemplate, '/api/ct/web/jeopardy_race/race/{{contestId}}/scenes/')

      // (b) extractContainerStatus: AD-071003 quota_full, already_solved, scene_inst_id, preferredHost
      assert.equal(isQuotaFullText('场景数量[3]达到上限, 请关闭其他场景后重试'), true)
      assert.equal(parseQuotaLimit('场景数量[3]达到上限, 请关闭其他场景后重试'), 3)
      const qRes = extractContainerStatus({ status: 200, json: { code: 'AD-071003', message: '场景数量[3]达到上限, 请关闭其他场景后重试' } }, inferredCr.status)
      assert.equal(qRes.state, 'quota_full')
      assert.equal(qRes.quotaLimit, 3)
      const solRes = extractContainerStatus({ status: 200, json: { code: 'AD-000000', data: { is_solved: true, with_scene_inst: false } } }, inferredCr.status)
      assert.equal(solRes.state, 'already_solved')
      const prefRes = extractContainerStatus({
        status: 200,
        json: {
          code: 'AD-000000',
          data: {
            scene_inst_id: 'sc_999',
            download: 'http://198.51.100.10/practice_attachment/ch.zip',
            access_modes: [
              { url: 'http://172.17.0.5:4444' },
              { url: 'http://198.51.100.10:39999' },
            ],
          },
        },
      }, inferredCr.status, { preferredHost: '198.51.100.10' })
      assert.equal(prefRes.state, 'running')
      assert.equal(prefRes.sceneInstId, 'sc_999')
      assert.equal(prefRes.endpoint, 'http://198.51.100.10:39999')

      // (c)-(f) Mock CyberRange two-step {{sceneInstId}}/connection/ server + quota + zombie + grace + auto-learn
      let v10Active = new Set()
      let v10PollCount = new Map()
      let v10QuotaLimit = 2
      let v10ForceQuota = false
      let v10Events = []
      const v10Server = http.createServer((req, res) => {
        const u = new URL(req.url, 'http://127.0.0.1')
        let body = ''
        req.on('data', c => { body += c })
        req.on('end', () => {
          const j = (() => { try { return JSON.parse(body || '{}') } catch { return {} } })()
          const send = (code, obj) => {
            const s = JSON.stringify(obj)
            res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(s) })
            res.end(s)
          }
          if (req.method === 'POST' && u.pathname === '/api/ct/web/jeopardy_race/race/r12345678/scenes/') {
            const pid = j.checkpoint_id
            v10Events.push(`start:${pid}:${Date.now()}`)
            if (v10ForceQuota || v10Active.size >= v10QuotaLimit) {
              return send(200, { code: 'AD-071003', message: `场景数量[${v10QuotaLimit}]达到上限, 请关闭其他场景后重试` })
            }
            v10Active.add(pid)
            v10PollCount.set(pid, 0)
            return send(201, { code: 'AD-000000', data: { scene_inst_id: `inst_${pid}` } })
          }
          if (req.method === 'DELETE' && u.pathname === '/api/ct/web/jeopardy_race/race/r12345678/scenes/') {
            const pid = j.checkpoint_id
            v10Events.push(`stop:${pid}:${Date.now()}`)
            v10Active.delete(pid)
            return send(200, { code: 'AD-000000', data: null })
          }
          const mChk = /^\/api\/ct\/web\/jeopardy_race\/race\/r12345678\/checkpoints\/([^/]+)\/$/.exec(u.pathname)
          if (req.method === 'GET' && mChk) {
            const pid = mChk[1]
            const cnt = (v10PollCount.get(pid) || 0) + 1
            v10PollCount.set(pid, cnt)
            return send(200, { code: 'AD-000000', data: { is_solved: false, with_scene_inst: true, scene_config: { id: `inst_${pid}` } } })
          }
          const mConn = /^\/api\/ct\/public\/service\/scene\/([^/]+)\/connection\/$/.exec(u.pathname)
          if (req.method === 'GET' && mConn) {
            const sid = mConn[1]
            const pid = sid.replace(/^inst_/, '')
            return send(200, { code: 'AD-000000', data: { access_modes: [{ url: `http://127.0.0.1:40${pid.length}1` }] } })
          }
          if (req.method === 'POST' && u.pathname === '/api/ct/web/jeopardy_race/race/r12345678/flag/') {
            return send(200, { code: 'AD-000000', data: { is_pass: true, is_duplicate: false, score: 100 } })
          }
          send(404, { code: 'NOT_FOUND' })
        })
      })
      const v10Port = await listenServer(v10Server)
      const v10Origin = `http://127.0.0.1:${v10Port}`
      const v10Home = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-v10-home-'))
      const v10Root = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-v10-root-'))
      const savedHome19 = process.env.DSH_HOME
      process.env.DSH_HOME = v10Home
      let v10Ctrl = null
      try {
        const v10Agents = new Map()
        let v10Default = { provider: 'info', model: 'deepseek-v4-pro', reasoningEffort: 'high' }
        const makeAg = (id, model, cwd = v10Root) => {
          const ag = {
            id,
            cwd,
            status: 'idle',
            _followups: [],
            _cancels: 0,
            _model: { ...model },
            _tools: new Map(),
            session: { id, seq: 3, log: [] },
            ctx: { tools: { register: (t) => { ag._tools.set(t.name, t); return () => ag._tools.delete(t.name) }, guard: () => () => {} } },
            model: {
              current: () => ({ ...ag._model }),
              select: (s) => { ag._model = { ...s } },
            },
            followup: (m) => { ag._followups.push(m) },
            cancel: () => { ag._cancels += 1; ag.status = 'idle' },
            whenIdle: () => Promise.resolve(),
          }
          v10Agents.set(id, ag)
          return ag
        }
        const v10Ctx = {
          agents: { get: id => v10Agents.get(id), list: () => [...v10Agents.values()] },
          sessionController: {
            create: async ({ sessionId }) => { makeAg(sessionId, v10Default); return { sessionId } },
            resolveAgent: async (id) => ({ agent: v10Agents.get(id) }),
          },
          sessionTitle: { rename: async () => {} },
          workspaceRegistry: { list: () => [], create: async (p) => ({ id: `ws-${path.basename(p)}`, path: p }) },
          approval: { setPolicy: () => {} },
          agentDefaultModel: {
            currentSelection: () => ({ ...v10Default }),
            saveSelection: async (s) => { v10Default = { ...s } },
          },
          llm: {
            listProviders: () => [
              { id: 'agent', name: 'Agent' },
              { id: 'info', name: 'Info' },
            ],
            listModels: async (pid) => pid === 'agent'
              ? [{ id: 'deepseek-v4.1-flash', name: 'DS 4.1', reasoning: { efforts: ['max'], defaultEffort: 'max' } }]
              : [{ id: 'deepseek-v4-pro', name: 'DS Pro', reasoning: { efforts: ['high'], defaultEffort: 'high' } }],
          },
          get: () => undefined,
        }
        v10Ctrl = new CtfController(v10Ctx)
        await v10Ctrl.init(v10Root)
        v10Ctrl.containerGraceMs = 150
        v10Ctrl.updateSettings({ autoStartSolvers: false, autoManageContainers: true, autoSubmitFlag: true, maxActiveContainers: 2 })
        const pAg = makeAg('plat-v10', { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' })
        v10Ctrl.state.ctfImport = {
          phase: 'done',
          finished: true,
          platform: { url: `${v10Origin}/page/ct/contest/flag/r12345678/ContestPage`, account: 'u', authType: 'password' },
          importId: 'imp_v10',
          submitQueue: [],
          containerQueue: [],
          activeContainers: [],
          zombiePlatformSlots: [],
          containerOp: null,
          submittingChallengeId: null,
          roles: { platform: { sessionId: pAg.id, label: '平台接入', title: 'CTF · 平台接入', status: 'done', tries: 0 } },
        }
        v10Ctrl.assignRole(pAg.id, { kind: 'challenge-platform', label: '平台接入' })
        v10Ctrl.attachRole(pAg)

        // Pre-existing 1.9.0 adapter.enc.json (submit-only, container.mode='agent') is enriched in-memory on read!
        const encPath = path.join(v10Root, '.ctf', 'secrets', 'adapter.enc.json')
        fs.mkdirSync(path.dirname(encPath), { recursive: true })
        fs.writeFileSync(encPath, JSON.stringify(v10Ctrl.vault.encryptSecretObject({
          version: 1,
          origin: v10Origin,
          platformFamily: 'cyberrange',
          contestId: '',
          auth: { headers: { Authorization: 'JWT SYNTH_LEGACY_190' }, cookie: '', stale: false },
          submit: { mode: 'http', urlTemplate: '/api/ct/web/jeopardy_race/race/r12345678/flag/', method: 'POST', bodyTemplate: { checkpoint_id: '{{platformId}}', flag: '{{flag}}' } },
          container: { mode: 'agent' },
        })), 'utf8')
        v10Ctrl._adapterCache = { sig: '', data: null }
        const enriched = v10Ctrl.readPlatformAdapter()
        assert.equal(enriched?.contestId, 'r12345678')
        assert.equal(enriched?.container?.mode, 'http')
        assert.equal(enriched?.container?.inferred, true)
        assert.equal(v10Ctrl.ctfImportUi().adapter.fastContainerStartReady, true)
        assert.equal(v10Ctrl.ctfImportUi().adapter.fastContainerStopReady, true)

        // Saving ONLY submit on cyberrange auto-infers fast container templates!
        v10Ctrl.savePlatformAdapter({
          platformFamily: 'cyberrange',
          auth: { headers: { Authorization: 'JWT SYNTH_V10' } },
          submit: { mode: 'http', urlTemplate: '/api/ct/web/jeopardy_race/race/r12345678/flag/', method: 'POST', bodyTemplate: { checkpoint_id: '{{platformId}}', flag: '{{flag}}' } },
        })
        assert.equal(v10Ctrl.ctfImportUi().adapter.fastContainerStartReady, true)
        assert.equal(v10Ctrl.ctfImportUi().adapter.fastContainerStopReady, true)

        const wA = v10Ctrl.createChallengeEntry({ title: 'WA', categoryName: 'Web', description: 'w', needsRemote: true, source: 'platform', platformId: 'pa' })
        const wB = v10Ctrl.createChallengeEntry({ title: 'WB', categoryName: 'Web', description: 'w', needsRemote: true, source: 'platform', platformId: 'pb' })
        const wC = v10Ctrl.createChallengeEntry({ title: 'WC', categoryName: 'Web', description: 'w', needsRemote: true, source: 'platform', platformId: 'pc' })
        const wIdle = v10Ctrl.createChallengeEntry({ title: 'CrazymixIdle', categoryName: 'Crypto', description: 'c', needsRemote: false, source: 'platform', platformId: 'pi' })
        const wErr = v10Ctrl.createChallengeEntry({ title: 'ErrRemote', categoryName: 'Pwn', description: 'p', needsRemote: true, source: 'platform', platformId: 'pe' })
        const agA = makeAg(wA.solverSessionId, { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' })
        const agB = makeAg(wB.solverSessionId, { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' })
        const agC = makeAg(wC.solverSessionId, { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' })
        const agIdle = makeAg(wIdle.solverSessionId, { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' })
        const agErr = makeAg(wErr.solverSessionId, { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' })
        const subAg = makeAg('sub-hyp-1', { provider: 'agent', model: 'deepseek-v4.1-flash', reasoningEffort: 'max' }, v10Root)
        subAg.parentSessionId = wIdle.solverSessionId
        v10Ctrl.state.challenges[wA.id].status = 'waiting_remote'
        v10Ctrl.state.challenges[wB.id].status = 'waiting_remote'
        v10Ctrl.state.challenges[wC.id].status = 'waiting_remote'
        v10Ctrl.state.challenges[wIdle.id].status = 'solving'
        v10Ctrl.state.challenges[wIdle.id].solverStartedAt = new Date().toISOString()
        v10Ctrl.state.challenges[wErr.id].status = 'solving'
        v10Ctrl.state.challenges[wErr.id].modelError = { code: 'AUTH', status: 401, shortMessage: '401', category: 'auth_or_quota', provider: 'agent' }
        v10Ctrl.state.challenges[wErr.id].container.status = 'stopped'

        // (c) Concurrent 2-slot fast start via two-step {{sceneInstId}} + connectionUrlTemplate
        v10Ctrl.requestContainerAction(wA.id, 'start', 'a')
        v10Ctrl.requestContainerAction(wB.id, 'start', 'b')
        await new Promise(r => setTimeout(r, 1550))
        assert.equal(v10Ctrl.state.challenges[wA.id].container.status, 'running')
        assert.equal(v10Ctrl.state.challenges[wB.id].container.status, 'running')
        assert.equal(v10Ctrl.state.challenges[wA.id].container.endpoint, 'http://127.0.0.1:4021')

        // (h) wakeSession/provideRemote auto-synced agA & agB to unified/default model BEFORE sending wakeup!
        assert.equal(agA.model.current().provider, 'info')
        assert.equal(agB.model.current().provider, 'info')
        assert.equal(agA._followups.length >= 1, true)

        // (d) AD-071003 quota_full re-queues instead of permanent error, clamps platformQuotaLimit, unblocks after stop!
        v10ForceQuota = true
        v10Ctrl.updateSettings({ maxActiveContainers: 4 })
        v10Ctrl.requestContainerAction(wC.id, 'start', 'c')
        await new Promise(r => setTimeout(r, 250))
        assert.equal(v10Ctrl.state.ctfImport.platformQuotaLimit, 2)
        assert.notEqual(v10Ctrl.state.challenges[wC.id].container.status, 'error')
        assert.equal(v10Ctrl.state.ctfImport.containerQueue.some(op => op.challengeId === wC.id), true)
        v10ForceQuota = false

        // (e) manual_required with live instance tracks zombiePlatformSlots, destroys废实例, preserves manual_required!
        await v10Ctrl.recordContainerResult(pAg, {
          challengeId: wB.id,
          status: 'manual_required',
          endpoint: 'http://127.0.0.1:4021',
          message: 'token gate broken',
        })
        await new Promise(r => setTimeout(r, 450))
        assert.equal(v10Ctrl.state.challenges[wB.id].status, 'waiting_remote')
        assert.equal(v10Ctrl.state.challenges[wB.id].container.status, 'manual_required')
        assert.equal(v10Ctrl.state.challenges[wB.id].container.endpoint, '')
        assert.equal((v10Ctrl.state.ctfImport.zombiePlatformSlots || []).includes(wB.id), false)
        // Stop grace period: wC must have started AFTER wB stopped + grace (>= 100ms)
        const stopBEntry = v10Events.find(e => e.startsWith('stop:pb:'))
        const startCAfter = v10Events.filter(e => e.startsWith('start:pc:')).slice(-1)[0]
        assert.equal(Boolean(stopBEntry && startCAfter), true, `events=${JSON.stringify(v10Events)}`)
        assert.equal(Number(startCAfter.split(':')[2]) - Number(stopBEntry.split(':')[2]) >= 100, true)
        await new Promise(r => setTimeout(r, 1450))
        assert.equal(v10Ctrl.state.challenges[wC.id].container.status, 'running')

        // (f) platformAlreadySolved converges cleanly without overwriting real flag file + direct ctf_platform_http flag sync
        const realFlagPath = path.join(v10Ctrl.state.challenges[wA.id].absDir, '本题flag.txt')
        fs.writeFileSync(realFlagPath, 'flag{real_kept}\n', 'utf8')
        await v10Ctrl.recordContainerResult(pAg, {
          challengeId: wA.id,
          status: 'already_solved',
          platformAlreadySolved: true,
          message: '无需重启：is_solved=true',
        })
        assert.equal(v10Ctrl.state.challenges[wA.id].status, 'solved')
        assert.equal(fs.readFileSync(realFlagPath, 'utf8').trim(), 'flag{real_kept}')
        // Direct ctf_platform_http POST /flag/ syncs wC to solved automatically!
        await pAg._tools.get('ctf_platform_http').execute({
          url: `${v10Origin}/api/ct/web/jeopardy_race/race/r12345678/flag/`,
          method: 'POST',
          body: { checkpoint_id: 'pc', flag: 'flag{direct_sync}' },
        })
        assert.equal(v10Ctrl.state.challenges[wC.id].status, 'solved')
        assert.equal(v10Ctrl.state.challenges[wC.id].finalFlag, 'flag{direct_sync}')

        // (g) agent0 model-error circuit breaker preserves containerOp & submittingChallengeId on queue head!
        v10Ctrl.state.ctfImport.modelError = { code: 'RATE_LIMIT', status: 429, shortMessage: '429', category: 'rate_limit', provider: 'agent' }
        const wD = v10Ctrl.createChallengeEntry({ title: 'WD', categoryName: 'Web', description: 'w', needsRemote: true, source: 'platform', platformId: 'pd' })
        v10Ctrl.state.ctfImport.containerOp = { id: 'cnt_cb', challengeId: wD.id, action: 'start', startedAt: new Date().toISOString() }
        // Simulate idle turn after 429: pumpPlatformWork must NOT drain containerQueue
        v10Ctrl.clearPlatformOpForTest?.()
        v10Ctrl.state.ctfImport.containerOp = null
        v10Ctrl.state.ctfImport.containerQueue.push({ id: 'cnt_cb2', challengeId: wD.id, action: 'start', forceAgentFallback: true, enqueuedAt: new Date().toISOString() })
        const pFollowBefore = pAg._followups.length
        await v10Ctrl.pumpPlatformWork()
        assert.equal(pAg._followups.length, pFollowBefore)
        assert.equal(v10Ctrl.state.ctfImport.containerQueue.some(op => op.id === 'cnt_cb2'), true)
        // onAutoSubmitIdle under model error re-queues instead of failing
        v10Ctrl.state.ctfImport.submittingChallengeId = wIdle.id
        v10Ctrl.state.challenges[wIdle.id].candidateFlag = 'flag{queued_cb}'
        v10Ctrl.onAutoSubmitIdle(wIdle.id)
        assert.equal(v10Ctrl.state.ctfImport.submittingChallengeId, null)
        assert.equal(v10Ctrl.state.ctfImport.submitQueue.some(q => q.challengeId === wIdle.id), true)
        assert.equal(v10Ctrl.state.challenges[wIdle.id].submissionStatus, 'queued')

        // (i) resumeErroredWithModel switches ALL non-solved + agent0 + subagent, does NOT spam clean idle wIdle, re-queues wErr container!
        const idleFollowBefore = agIdle._followups.length
        const errFollowBefore = agErr._followups.length
        v10Ctrl.state.challenges[wB.id].status = 'waiting_remote'
        const rRec = await v10Ctrl.resumeErroredWithModel({ selection: { provider: 'info', model: 'deepseek-v4-pro', reasoningEffort: 'high' } })
        assert.equal(rRec.appliedCount >= 4, true)
        assert.equal(rRec.subagentsSynced >= 1, true)
        assert.equal(agB.model.current().provider, 'info')
        assert.equal(agIdle.model.current().provider, 'info')
        assert.equal(subAg.model.current().provider, 'info')
        assert.equal(pAg.model.current().provider, 'info')
        assert.equal(agIdle._followups.length, idleFollowBefore, 'clean idle solving session must NOT be spammed')
        assert.equal(agErr._followups.length, errFollowBefore, 'remote errored challenge with stopped container should re-queue container instead of waking dead port')
        assert.equal(rRec.requeuedContainers >= 1, true)
        assert.equal(v10Ctrl.state.challenges[wErr.id].status, 'waiting_remote')

        // (j) startAllChallenges recovers agent0, re-queues stalled waiting_remote (skipping manual_required!), starts staged!
        const wStalled = v10Ctrl.createChallengeEntry({ title: 'WStalled', categoryName: 'Pwn', description: 'p', needsRemote: true, source: 'platform', platformId: 'ps' })
        v10Ctrl.state.challenges[wStalled.id].status = 'waiting_remote'
        v10Ctrl.state.challenges[wStalled.id].container.status = 'error'
        const wStaged = v10Ctrl.createChallengeEntry({ title: 'WStaged', categoryName: 'Crypto', description: 'c', needsRemote: false, source: 'platform', platformId: 'pst' })
        v10Ctrl.state.ctfImport.modelError = { code: 'AUTH', status: 401, shortMessage: '401' }
        v10Ctrl.state.ctfImport.containerQueue = []
        const rStartAll = await v10Ctrl.startAllChallenges()
        assert.equal(rStartAll.platformResumed, true)
        assert.equal(rStartAll.requeuedContainers >= 1, true)
        assert.equal(rStartAll.started >= 1, true)
        assert.equal(v10Ctrl.state.challenges[wB.id].container.status, 'manual_required')

        // (k) switchChallengeModel debounce & no-abort guard when running smoothly on target model
        agIdle.status = 'running'
        const cancelsBefore = agIdle._cancels
        const rSw1 = await v10Ctrl.switchChallengeModel({ challengeId: wIdle.id, selection: { provider: 'info', model: 'deepseek-v4-pro', reasoningEffort: 'high' }, resume: true })
        assert.equal(agIdle._cancels, cancelsBefore, 'must NOT abort healthy session already on target model')
        assert.equal(rSw1.resumed, false)
        const rSw2 = await v10Ctrl.switchChallengeModel({ challengeId: wIdle.id, selection: { provider: 'info', model: 'deepseek-v4-pro', reasoningEffort: 'high' }, resume: true })
        assert.equal(rSw2.debounced, true)
      } finally {
        v10Ctrl?.dispose()
        await closeServer(v10Server)
        if (savedHome19 === undefined) delete process.env.DSH_HOME
        else process.env.DSH_HOME = savedHome19
        fs.rmSync(v10Home, { recursive: true, force: true })
        fs.rmSync(v10Root, { recursive: true, force: true })
      }
    }

    // 16. First-class reasoningEffort control (pre-init, post-init, effectiveMeta, strict rejection, UI anchors)
    {
      const reHome = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-ctf-re-home-'))
      const reRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-ctf-re-root-'))
      const reSavedHome = process.env.DSH_HOME
      process.env.DSH_HOME = reHome
      let defSel = { provider: 'demo', model: 'thinker', reasoningEffort: 'high' }
      const savedDefs = []
      const reAgents = new Map()
      const mkReAgent = (id, initModel) => {
        let cur = { ...initModel }
        const ag = {
          id,
          status: 'idle',
          session: { id, log: [] },
          model: {
            current: () => ({ ...cur }),
            select: (sel) => { cur = { ...sel } },
          },
          followup: () => {},
          cancel: () => {},
          whenIdle: async () => {},
          ctx: { tools: { register: () => () => {}, guard: () => () => {} } },
        }
        reAgents.set(id, ag)
        return ag
      }
      const reCatalog = {
        demo: [
          {
            id: 'thinker',
            name: 'Thinker',
            contextWindow: 200000,
            efforts: [
              { id: 'off', name: 'Off' },
              { id: 'low', name: 'Low' },
              { id: 'medium', name: 'Medium' },
              { id: 'high', name: 'High' },
              { id: 'max', name: 'Max' },
            ],
            defaultEffort: 'high',
          },
        ],
      }
      const reCtx = {
        logger: { warn: () => {}, info: () => {}, error: () => {} },
        llm: {
          listProviders: () => [{ id: 'demo', name: 'Demo' }],
          listModels: async (pid) => (reCatalog[pid] || []).map(m => ({ provider: pid, id: m.id, name: m.name, inputModalities: ['text'] })),
          resolveModelInfo: async (pid, mid) => {
            const m = (reCatalog[pid] || []).find(x => x.id === mid)
            return {
              provider: pid, id: mid, name: m.name,
              context: { contextWindow: m.contextWindow },
              reasoning: { efforts: m.efforts, defaultEffort: m.defaultEffort },
            }
          },
          resolveCallConfig: async (cfg) => {
            const m = (reCatalog[cfg.provider] || []).find(x => x.id === cfg.model)
            if (cfg.reasoningEffort && !m.efforts.some(e => e.id === cfg.reasoningEffort)) {
              throw Object.assign(new Error(`unsupported reasoning effort "${cfg.reasoningEffort}"`), { code: 'UNSUPPORTED_REASONING_EFFORT' })
            }
            return { ...cfg }
          },
        },
        agentDefaultModel: {
          currentSelection: () => ({ ...defSel }),
          saveSelection: async (next) => { defSel = { ...next }; savedDefs.push({ ...next }) },
        },
        agents: {
          get: (id) => reAgents.get(id),
          list: () => [...reAgents.values()],
        },
        workspaceRegistry: {
          list: () => [],
          create: async (p, t) => ({ id: `ws_${path.basename(p)}`, path: p, title: t }),
        },
        sessionController: {
          createSession: async () => ({ id: `sid_${Math.random().toString(36).slice(2, 8)}` }),
          openSession: async (id) => reAgents.get(id),
        },
      }
      const reCtrl = new CtfController(reCtx, { homeDir: reHome })
      try {
        // Pre-init updateModelConfig & setReasoningEffort must work without throwing!
        const preCfg = await reCtrl.updateModelConfig({
          mode: 'follow_dsh',
          dshDefault: { provider: 'demo', model: 'thinker', reasoningEffort: 'low' },
        })
        assert.equal(preCfg.appliedCount, 0)
        assert.equal(defSel.reasoningEffort, 'low')
        const preEff = await reCtrl.setReasoningEffort({ reasoningEffort: 'max' })
        assert.equal(preEff.selection.reasoningEffort, 'max')
        assert.equal(defSel.reasoningEffort, 'max')
        await assert.rejects(() => reCtrl.setReasoningEffort({ reasoningEffort: 'invalid-effort' }), /不支持思考推理等级/)

        // Post-init: effectiveMeta, setReasoningEffort across solver + agent0 + subagent, and invalid effort rejection
        await reCtrl.init(reRoot)
        const catRes = await reCtrl.getModelCatalogAsync(true)
        assert.equal(catRes.summary.effectiveMeta.solver.reasoningEfforts.length, 5)
        assert.equal(catRes.summary.effectiveMeta.solver.defaultReasoningEffort, 'high')
        const chRe = reCtrl.createChallengeEntry({ title: 'ReEff', categoryName: 'Web', description: 'test' })
        const agS = mkReAgent('sid_re_solver', { provider: 'demo', model: 'thinker', reasoningEffort: 'max' })
        const agP = mkReAgent('sid_re_plat', { provider: 'demo', model: 'thinker', reasoningEffort: 'max' })
        const agSub = mkReAgent('sid_re_sub', { provider: 'demo', model: 'thinker', reasoningEffort: 'max' })
        agSub.parentSessionId = agS.id
        reCtrl.state.challenges[chRe.id].solverSessionId = agS.id
        reCtrl.state.challenges[chRe.id].status = 'solving'
        reCtrl.state.sessionRoles[agS.id] = { kind: 'challenge-solver', challengeId: chRe.id, root: reRoot }
        reCtrl.state.ctfImport = { phase: 'done', roles: { platform: { sessionId: agP.id, status: 'done' } }, lastModel: { provider: 'demo', model: 'thinker', reasoningEffort: 'max' } }
        reCtrl.state.sessionRoles[agP.id] = { kind: 'challenge-platform', root: reRoot }

        const effRes = await reCtrl.setReasoningEffort({ reasoningEffort: 'medium', target: 'all' })
        assert.equal(effRes.selection.reasoningEffort, 'medium')
        assert.equal(defSel.reasoningEffort, 'medium')
        assert.equal(agS.model.current().reasoningEffort, 'medium')
        assert.equal(agP.model.current().reasoningEffort, 'medium')
        assert.equal(agSub.model.current().reasoningEffort, 'medium')
        await assert.rejects(() => reCtrl.setReasoningEffort({ reasoningEffort: 'invalid-effort', target: 'all' }), /不支持思考推理等级/)
        assert.equal(reCtrl.modelUiSummary().effective.solver.reasoningEffort, 'medium')
        assert.equal(reCtrl.modelUiSummary().effectiveMeta.solver.reasoningEfforts.length, 5)
        const clientSrcRe = fs.readFileSync(path.resolve(HERE, '..', 'dsh-ctf', 'client.js'), 'utf8')
        assert.equal(clientSrcRe.includes('ReasoningEffortPicker'), true)
        assert.equal(clientSrcRe.includes('/models/reasoning-effort'), true)
        assert.equal(clientSrcRe.includes('dsh-ctf-effort-quickbar'), true)
      } finally {
        reCtrl?.dispose()
        if (reSavedHome === undefined) delete process.env.DSH_HOME
        else process.env.DSH_HOME = reSavedHome
        fs.rmSync(reHome, { recursive: true, force: true })
        fs.rmSync(reRoot, { recursive: true, force: true })
      }
    }
  } finally {
    await closeServer(ctfdMock.srv)
    await closeServer(gzMock.srv)
    await closeServer(genericMock.srv)
    await closeServer(cyberMock.srv)
  }

  // Dynamic PC Performance Governor tests
  const tAuto = localResourceTelemetry({ perfProfile: 'auto', autoOffloadRamGb: 6, maxLocalWorkers: 0, maxConcurrentSolvers: 0 })
  const tEco = localResourceTelemetry({ perfProfile: 'eco', autoOffloadRamGb: 6, maxLocalWorkers: 0, maxConcurrentSolvers: 0 })
  const tBal = localResourceTelemetry({ perfProfile: 'balanced', autoOffloadRamGb: 6, maxLocalWorkers: 0, maxConcurrentSolvers: 0 })
  const tTurbo = localResourceTelemetry({ perfProfile: 'turbo', autoOffloadRamGb: 6, maxLocalWorkers: 0, maxConcurrentSolvers: 0 })
  assert.ok(tAuto.totalRamGb > 0 && tAuto.cpuThreads >= 1)
  assert.ok(tEco.effectiveLocalWorkers <= tTurbo.effectiveLocalWorkers)
  assert.equal(tEco.perfProfile, 'eco')
  assert.equal(tBal.perfProfile, 'balanced')
  assert.equal(tTurbo.recommendedSolverCap, 0)
  assert.ok(tEco.recommendedSolverCap >= 2 && tEco.recommendedSolverCap <= 4)
  assert.equal(localResourceTelemetry({ perfProfile: 'auto', maxLocalWorkers: 3, maxConcurrentSolvers: 5 }).effectiveLocalWorkers, 3)
  assert.equal(localResourceTelemetry({ perfProfile: 'auto', maxLocalWorkers: 3, maxConcurrentSolvers: 5 }).recommendedSolverCap, 5)
  const prevCfg = readComputeConfig(tmpHome)
  ctrl.updateComputeSettings({ perfProfile: 'eco', autoOffloadRamGb: 8.5, maxLocalWorkers: 4, maxConcurrentSolvers: 3 })
  const ecoCfg = readComputeConfig(tmpHome)
  assert.equal(ecoCfg.perfProfile, 'eco')
  assert.equal(ecoCfg.autoOffloadRamGb, 8.5)
  assert.equal(ecoCfg.maxLocalWorkers, 4)
  assert.equal(ecoCfg.maxConcurrentSolvers, 3)
  assert.equal(ctrl.maxConcurrentAgents(), 3)
  assert.ok(ctrl.computeUi().telemetry.perfProfile === 'eco')
  ctrl.updateComputeSettings({
    perfProfile: prevCfg.perfProfile,
    autoOffloadRamGb: prevCfg.autoOffloadRamGb,
    maxLocalWorkers: prevCfg.maxLocalWorkers,
    maxConcurrentSolvers: prevCfg.maxConcurrentSolvers,
  })
  assert.equal(readComputeConfig(tmpHome).perfProfile, 'auto')
  // Test GET /compute/telemetry HTTP route registered by plugin
  {
    const telRoutes = []
    const telCtx = {
      webServer: {
        register: (r) => { telRoutes.push(r); return () => {} },
        addRoute: (r) => { telRoutes.push(r); return () => {} },
        registerHttpRoute: (r) => { telRoutes.push(r); return () => {} },
      },
      agents: mockCtx.agents,
      workspaceRegistry: mockCtx.workspaceRegistry,
      sessionController: mockCtx.sessionController,
      sessionTitle: mockCtx.sessionTitle,
      approval: mockCtx.approval,
      llm: {},
      agentDefaultModel: {},
      on: () => () => {},
      effect: (fn) => {
        const d = fn?.()
        return typeof d === 'function' ? d : () => {}
      },
    }
    const disposeTel = applyPlugin(telCtx)
    const catchAll = telRoutes.find(r => r && typeof r.handler === 'function')
    if (catchAll) {
      let telStatus = 0
      let telBody = ''
      const fakeReq = new EventEmitter()
      fakeReq.method = 'GET'
      fakeReq.url = '/ctf-plugin/api/compute/telemetry'
      fakeReq.headers = { host: '127.0.0.1' }
      const fakeRes = {
        headersSent: false,
        writeHead(code) { telStatus = code; this.headersSent = true },
        end(buf) { telBody = buf ? buf.toString('utf8') : '' },
      }
      await catchAll.handler(fakeReq, fakeRes)
      assert.equal(telStatus, 200)
      const parsedTel = JSON.parse(telBody)
      assert.equal(parsedTel.ok, true)
      assert.ok(parsedTel.telemetry && parsedTel.telemetry.totalRamGb > 0)
    }
    if (typeof disposeTel === 'function') disposeTel()
    ctrl.dispose?.()
  }

  // Verify new ctf-mobile and web_deep_vuln router rules
  const rMob = classifyAndRouteChallenge({ title: 'BabyAPK', category: 'Misc', description: 'Android APK reverse with jadx and frida' })
  assert.equal(rMob.archetypeId, 'mobile_apk')
  assert.ok(rMob.skills.includes('ctf-mobile'))
  const rWebDeep = classifyAndRouteChallenge({ title: 'TemplateBox', category: 'Web', description: 'Flask Jinja2 SSTI bypass and phar unserialize' })
  assert.equal(rWebDeep.archetypeId, 'web_deep_vuln')
  assert.ok(rWebDeep.skills.includes('ctf-web'))

  // Audit regression checks: deleteChallenge timer/cache cleanup, live telemetry helper, SSE error/cap guards
  {
    const delRes = await ctrl.createChallenge({ title: 'CleanupProbe', category: 'Misc', description: 'temp', needsRemote: false })
    const delCh = delRes.challenges.find(c => c.title === 'CleanupProbe')
    assert.ok(delCh)
    const dummyTimer = setTimeout(() => {}, 60000)
    ctrl.containerRetryTimers.set(delCh.id, dummyTimer)
    ctrl.singleSwitchTimestamps.set(delCh.id, Date.now())
    ctrl.singleSwitchTimestamps.set(`ch:${delCh.id}`, Date.now())
    ctrl._chFilesCache.set(delCh.id, { ts: Date.now(), files: [] })
    ctrl.deleteChallenge(delCh.id)
    assert.equal(ctrl.containerRetryTimers.has(delCh.id), false)
    assert.equal(ctrl.singleSwitchTimestamps.has(delCh.id), false)
    assert.equal(ctrl.singleSwitchTimestamps.has(`ch:${delCh.id}`), false)
    assert.equal(ctrl._chFilesCache.has(delCh.id), false)
    const cliTxt = fs.readFileSync(path.join(PLUGIN_DIR, 'client.js'), 'utf8')
    assert.equal(cliTxt.includes('async function refreshSidebarTelemetry('), true)
    const idxTxt = fs.readFileSync(path.join(PLUGIN_DIR, 'index.js'), 'utf8')
    assert.equal(idxTxt.includes('MAX_SSE_CLIENTS'), true)
    assert.equal(idxTxt.includes("req.on?.('error', cleanup)"), true)
    assert.equal(idxTxt.includes("res.on?.('error', cleanup)"), true)
    // Zero native window.confirm() anywhere in client.js (Electron/WebView safe!)
    assert.equal(cliTxt.includes('window.confirm('), false)
    assert.equal(idxTxt.includes("'/challenge/containers/sync-live'"), true)

    // v2026.31 universal CTF + 6-layer anti-contention + full edit/delete regression suite
    assert.equal(isQuotaFullText('The number of scenes [1] has reached the maximum. Please close other scenes and try again'), true)
    assert.equal(parseQuotaLimit('The number of scenes [1] has reached the maximum. Please close other scenes and try again'), 1)
    assert.equal(parseQuotaLimit('The number of scenes [4] has reached the maximum'), 4)
    assert.equal(ctrl.state.categories.includes('Blockchain'), true)
    assert.equal(ctrl.state.categories.includes('Hardware'), true)
    assert.equal(ctrl.state.categories.includes('Cloud'), true)
    assert.equal(ctrl.state.settings.prewarmContainers, false)

    // Router checks for 5 new universal CTF archetypes
    assert.equal(classifyAndRouteChallenge({ title: 'IR-Hunt', description: 'sysmon jsonl processguid dns exfil' }).archetypeId, 'forensics_ir_sysmon')
    assert.equal(classifyAndRouteChallenge({ title: 'Voice', description: '模糊录音 语音 降噪 whisper asr' }).archetypeId, 'misc_audio_asr')
    assert.equal(classifyAndRouteChallenge({ title: 'Jail1', description: 'pyjail sandbox escape 沙箱逃逸' }).archetypeId, 'misc_jail_game')
    assert.equal(classifyAndRouteChallenge({ title: 'DeFi', description: 'solidity smart contract reentrancy foundry' }).archetypeId, 'blockchain_web3')
    assert.equal(classifyAndRouteChallenge({ title: 'Bus', description: 'logic analyzer uart spi firmware sigrok' }).archetypeId, 'hardware_iot_rf')

    // Solver runtime tool guard blocks vault key / adapter.enc.json / platform container API
    let capturedGuard = null
    const guardSolverSid = 'solver-guard-test'
    const guardCh = ctrl.createChallengeEntry({ title: 'GuardTest', categoryName: 'Web', description: 'orig desc', needsRemote: true, source: 'platform', platformId: 'pg_1' })
    ctrl.state.sessionRoles[guardSolverSid] = { kind: 'challenge-solver', challengeId: guardCh.id, root: tmpRoot }
    const gAgent = {
      id: guardSolverSid,
      ctx: { tools: { register: () => () => {}, guard: (fn) => { capturedGuard = fn; return () => {} } } },
    }
    ctrl.attachRole(gAgent)
    assert.equal(typeof capturedGuard, 'function')
    assert.equal(typeof capturedGuard({ name: 'read', arguments: { path: '/tmp/dsh-home/.vanguard-ctf-vault.key' } }), 'string')
    assert.equal(typeof capturedGuard({ name: 'pwsh', arguments: { command: 'type .ctf\\secrets\\adapter.enc.json' } }), 'string')
    assert.equal(typeof capturedGuard({ name: 'pwsh', arguments: { command: 'node relogin.mjs' } }), 'string')
    assert.equal(typeof capturedGuard({ name: 'pwsh', arguments: { command: `curl ${platformOrigin}/api/ct/web/jeopardy_race/race/r1/scenes/` } }), 'string')
    assert.equal(capturedGuard({ name: 'pwsh', arguments: { command: 'curl http://web-1234.target.local:8080/api/mp/auth/login' } }), undefined)
    assert.equal(capturedGuard({ name: 'ctf_report_flag', arguments: { flag: 'flag{ok}' } }), undefined)

    // Memory-only live adapter auth (disk copy stripped!)
    ctrl.savePlatformAdapter({
      platformFamily: 'cyberrange',
      contestId: 'rc_mem',
      auth: { headers: { Authorization: 'JWT MEM_ONLY_SECRET_TOKEN_XYZ' }, cookie: 'sid=MEM_COOKIE_999' },
      submit: { mode: 'http', urlTemplate: '/api/ct/web/jeopardy_race/race/rc_mem/flag/', method: 'POST', bodyTemplate: { checkpoint_id: '{{platformId}}', flag: '{{flag}}' } },
    })
    assert.equal(ctrl.readPlatformAdapter().auth.headers.Authorization, 'JWT MEM_ONLY_SECRET_TOKEN_XYZ')
    const encDiskRaw = fs.readFileSync(path.join(tmpRoot, '.ctf', 'secrets', 'adapter.enc.json'), 'utf8')
    const decDiskOnly = ctrl.vault.decryptSecretObject(JSON.parse(encDiskRaw))
    assert.equal(decDiskOnly.auth.memoryOnly, true)
    assert.equal(decDiskOnly.auth.cookie, '')
    assert.deepEqual(decDiskOnly.auth.headers, {})

    // Full updateChallenge: title, category, description rewrite, add/remove attachments, excludeFromAuto, purge queued starts
    ctrl.state.ctfImport.containerQueue.push({ id: 'cnt_q_purge', challengeId: guardCh.id, action: 'start', enqueuedAt: new Date().toISOString() })
    ctrl.updateChallenge(guardCh.id, {
      title: 'GuardRenamed',
      category: 'Blockchain',
      description: 'UPDATED_DESC_BODY_12345',
      needsRemote: false,
      excludeFromAuto: true,
      addAttachments: [{ name: 'extra.txt', dataBase64: Buffer.from('hello').toString('base64') }],
    })
    const upCh = ctrl.state.challenges[guardCh.id]
    assert.equal(upCh.title, 'GuardRenamed')
    assert.equal(upCh.category, 'Blockchain')
    assert.equal(upCh.excludeFromAuto, true)
    assert.equal(upCh.hasAttachments, true)
    assert.equal(ctrl.state.ctfImport.containerQueue.some(x => x.challengeId === guardCh.id), false)
    const mdAfter = fs.readFileSync(path.join(upCh.absDir, '题目描述.md'), 'utf8')
    assert.equal(mdAfter.includes('UPDATED_DESC_BODY_12345'), true)
    ctrl.updateChallenge(guardCh.id, { removeAttachments: [upCh.attachments[0].file] })
    assert.equal(ctrl.state.challenges[guardCh.id].hasAttachments, false)

    // Per-category quota tracking + applyLiveScenes read-only sync
    const pwnQ = ctrl.createChallengeEntry({ title: 'PwnQuota', categoryName: 'Pwn', description: 'p', needsRemote: true, source: 'platform', platformId: 'pq_1' })
    const webRun = ctrl.createChallengeEntry({ title: 'WebLive', categoryName: 'Web', description: 'w', needsRemote: true, source: 'platform', platformId: 'wl_1' })
    const webDead = ctrl.createChallengeEntry({ title: 'WebDead', categoryName: 'Web', description: 'w', needsRemote: true, source: 'platform', platformId: 'wd_1' })
    ctrl.state.ctfImport.activeContainers = [webRun.id, webDead.id]
    ctrl.state.challenges[webDead.id].container = { status: 'running', endpoint: 'http://dead.local:80', startedAt: new Date().toISOString(), expiresAt: null, message: '' }
    ctrl.requeueContainerForQuota({ id: 'cnt_pq', challengeId: pwnQ.id, action: 'start' }, 'The number of scenes [1] has reached the maximum.', 1)
    assert.equal(ctrl.state.ctfImport.categoryQuotaLimits.pwn, 1)
    assert.equal(ctrl.effectiveCategoryContainerSlots('Pwn'), 1)
    assert.equal(ctrl.state.ctfImport.platformQuotaLimit || null, null)
    // applyLiveScenes clears dead endpoint & keeps live running
    await ctrl.applyLiveScenes({
      scenes: [
        { platformId: 'wl_1', status: 'running', endpoint: 'http://live.local:80/' },
        { platformId: 'wd_1', status: 'stopped', message: 'scene_status=3' },
        { platformId: 'pq_1', status: 'already_solved', flag: 'flag{live_sync}' },
      ],
    })
    assert.equal(ctrl.state.challenges[webDead.id].container.status, 'stopped')
    assert.equal(ctrl.state.challenges[webDead.id].container.endpoint, '')
    assert.equal(ctrl.state.challenges[webRun.id].container.endpoint, 'http://live.local:80/')
    assert.equal(ctrl.state.challenges[pwnQ.id].status, 'solved')

    // deleteChallenge clears containerOp + submittingChallengeId + zombiePlatformSlots
    ctrl.state.ctfImport.containerOp = { id: 'cnt_delop', challengeId: webDead.id, action: 'start' }
    ctrl.state.ctfImport.submittingChallengeId = webDead.id
    ctrl.state.ctfImport.zombiePlatformSlots = [webDead.id]
    ctrl.deleteChallenge(webDead.id)
    assert.equal(ctrl.state.ctfImport.containerOp, null)
    assert.equal(ctrl.state.ctfImport.submittingChallengeId, null)
    assert.equal(ctrl.state.ctfImport.zombiePlatformSlots.includes(webDead.id), false)
    ctrl.deleteChallenge(guardCh.id)
    ctrl.deleteChallenge(pwnQ.id)
    ctrl.deleteChallenge(webRun.id)
  }

  // DSH 0.4.0-rc.1 compatibility checks
  {
    const pkg = JSON.parse(fs.readFileSync(path.join(PLUGIN_DIR, 'package.json'), 'utf8'))
    assert.ok(String(pkg?.engines?.dsh ?? '').includes('0.4.0-rc.1'), 'engines.dsh must accept 0.4.0-rc.1')
    assert.ok(String(pkg?.engines?.dsh ?? '').includes('0.3.0-rc.2'), 'engines.dsh must remain backward-compatible with 0.3.0-rc.2')

    // 1) ensureWorkspaces matches DSH 0.4.0 Environment-v3 workspaces without ws.path
    const expectedDirs = [ctrl.theoryDir(), ctrl.ctfDir(), ctrl.reportDir()].map(d => fs.realpathSync(d))
    const envWsList = expectedDirs.map((d, i) => ({
      id: `ws_env_${i}`,
      defaultEnvironmentId: `env_${i}`,
    }))
    let wsCreateCalls = 0
    const envCtx = {
      workspaceRegistry: {
        list: () => envWsList,
        environments: {
          mainDirectory: (envId) => {
            const idx = Number(String(envId).replace('env_', ''))
            return expectedDirs[idx]
          },
        },
        create: async () => { wsCreateCalls += 1; return { id: 'ws_dup' } },
      },
    }
    const wsCtrl = new CtfController(envCtx)
    wsCtrl.root = ctrl.root
    const wsIds = await wsCtrl.ensureWorkspaces()
    assert.equal(wsCreateCalls, 0, 'ensureWorkspaces must match Environment-v3 via mainDirectory without duplicating')
    assert.deepEqual(wsIds, { theory: 'ws_env_0', ctf: 'ws_env_1', report: 'ws_env_2' })

    // 1b) resolveByPath takes priority when present
    let resolveHits = 0
    const resCtx = {
      workspaceRegistry: {
        list: () => [],
        resolveByPath: (dir) => {
          resolveHits += 1
          const idx = expectedDirs.indexOf(dir)
          return idx >= 0 ? { id: `ws_rbp_${idx}` } : undefined
        },
        create: async () => { wsCreateCalls += 1; return { id: 'ws_dup' } },
      },
    }
    const resCtrl = new CtfController(resCtx)
    resCtrl.root = ctrl.root
    const rbpIds = await resCtrl.ensureWorkspaces()
    assert.equal(resolveHits, 3)
    assert.equal(wsCreateCalls, 0)
    assert.deepEqual(rbpIds, { theory: 'ws_rbp_0', ctf: 'ws_rbp_1', report: 'ws_rbp_2' })

    // 2) updateChallenge passes live agent.session to sessionTitle.rename, and sessionController.rename for cold sessions
    const liveRenames = []
    const coldRenames = []
    const liveSessionObj = { id: 'sess_live_040', marker: 'SESSION_OBJ' }
    const origTitleRename = mockCtx.sessionTitle.rename
    const origCtrlRename = mockCtx.sessionController.rename
    mockCtx.sessionTitle.rename = async (sessionArg, title) => { liveRenames.push({ sessionArg, title }) }
    mockCtx.sessionController.rename = async (req) => { coldRenames.push(req) }
    try {
      await ctrl.createChallenge({ category: 'Misc', title: 'LiveRename040', description: 'desc' })
      const liveCh = Object.values(ctrl.state.challenges).find(c => c.title === 'LiveRename040')
      liveCh.solverSessionId = 'sess_live_040'
      agents.set('sess_live_040', { id: 'sess_live_040', status: 'idle', session: liveSessionObj, cancel: () => {} })
      ctrl.updateChallenge(liveCh.id, { title: 'LiveRename040New' })
      assert.equal(liveRenames.length, 1)
      assert.equal(liveRenames[0].sessionArg, liveSessionObj)
      assert.equal(typeof liveRenames[0].sessionArg, 'object')
      assert.equal(coldRenames.length, 0)

      agents.delete('sess_live_040')
      ctrl.updateChallenge(liveCh.id, { title: 'ColdRename040' })
      assert.equal(coldRenames.length, 1)
      assert.equal(coldRenames[0].sessionId, 'sess_live_040')
      assert.ok(String(coldRenames[0].title).includes('ColdRename040'))

      // 3) onWorkspaceSessionsStop cancels live agent and pauses running challenge
      let cancelledReason = null
      liveCh.status = 'running'
      agents.set('sess_live_040', {
        id: 'sess_live_040',
        status: 'running',
        session: liveSessionObj,
        cancel: (r) => { cancelledReason = r },
      })
      ctrl.onWorkspaceSessionsStop(['sess_live_040'])
      assert.deepEqual(cancelledReason, { kind: 'user' })
      assert.equal(ctrl.state.challenges[liveCh.id].status, 'paused')

      // 4) deleteChallenge prefers workspaceRegistry.deleteSession, falls back to archiveSession({ stopActivity: true })
      const deletedSids = []
      const archivedCalls = []
      const origDeleteSession = mockCtx.workspaceRegistry.deleteSession
      const origArchiveSession = mockCtx.workspaceRegistry.archiveSession
      mockCtx.workspaceRegistry.deleteSession = async (sid) => { deletedSids.push(sid) }
      mockCtx.workspaceRegistry.archiveSession = async (sid, opts) => { archivedCalls.push({ sid, opts }) }
      try {
        ctrl.deleteChallenge(liveCh.id)
        await new Promise(r => setImmediate(r))
        assert.deepEqual(deletedSids, ['sess_live_040'])
        assert.equal(archivedCalls.length, 0)

        await ctrl.createChallenge({ category: 'Web', title: 'DelFallback040', description: 'd' })
        const fbCh = Object.values(ctrl.state.challenges).find(c => c.title === 'DelFallback040')
        fbCh.solverSessionId = 'sess_fb_040'
        mockCtx.workspaceRegistry.deleteSession = async () => { throw new Error('unsupported') }
        ctrl.deleteChallenge(fbCh.id)
        await new Promise(r => setImmediate(r))
        assert.equal(archivedCalls.length, 1)
        assert.deepEqual(archivedCalls[0], { sid: 'sess_fb_040', opts: { stopActivity: true } })
      } finally {
        if (origDeleteSession === undefined) delete mockCtx.workspaceRegistry.deleteSession
        else mockCtx.workspaceRegistry.deleteSession = origDeleteSession
        mockCtx.workspaceRegistry.archiveSession = origArchiveSession
      }
    } finally {
      mockCtx.sessionTitle.rename = origTitleRename
      if (origCtrlRename === undefined) delete mockCtx.sessionController.rename
      else mockCtx.sessionController.rename = origCtrlRename
      agents.delete('sess_live_040')
    }
  }

  // Vault cleanup
  vault.remove(saved.id)
  for (const x of vbRes.imported) vault.remove(x.id)
  assert.equal(vault.listMasked().length, 0)
  vault.upsert({ name: 'B', url: 'https://b.example.com', authType: 'token', token: 'SYNTH_T2' })
  assert.equal(vault.listMasked().length, 1)
  vault.clearAll()
  assert.equal(vault.listMasked().length, 0)

  const pyPath = findPython()
  assert.ok(typeof pyPath === 'string')

  console.log(JSON.stringify({
    ok: true,
    vault_aes_gcm: true,
    role_isolation: true,
    preset_bound: 'guosai2026',
    auto_download_attachments: true,
    relative_url_download: true,
    cross_origin_auth_stripped: true,
    auto_submit_toggle: true,
    manual_submit_override: true,
    multi_manual_queue: true,
    sse_flag_push: true,
    baidu_pan_link_extract: true,
    baidu_local_import: true,
    baidu_auto_watch: true,
    multi_cloud_providers: true,
    direct_url_auto_dl: true,
    metadata_auto_detect: true,
    compute_node_vault: true,
    ssh_config_discover: true,
    discover_ssh_config_opt_in: true,
    agent0_card_enlarged: true,
    compute_remote_gate: true,
    compute_cross_lang_aes: true,
    skill_auto_router: true,
    flag_format_guard: true,
    unlimited_agent_pool: true,
    manual_triage_edit: true,
    auto_container_ops: true,
    windows_remote_node: true,
    batch_vault_import: true,
    multi_platform_detect: true,
    fast_path_adapter_submit: true,
    strict_submit_before_stop: true,
    concurrent_container_slots: true,
    dynamic_container_stepper: true,
    container_watchdog_recovery: true,
    no_scene_queue_guard: true,
    flag_popup_inplace_upgrade: true,
    rust_native_core: true,
    rust_sha256_exact: true,
    rev_short_circuit: true,
    adapter_clear_route: true,
    uistate_100x_under_250ms: true,
    dsh_native_ui_redesign: true,
    dsh_model_catalog_read: true,
    model_switch_global_and_role: true,
    model_error_detect_and_resume: true,
    model_auto_failover_chain: true,
    one_click_start_stop_all: true,
    start_stop_race_guard: true,
    agent0_auto_failover: true,
    failed_model_no_bounce: true,
    interrupt_running_model_switch: true,
    ui_polish_guards: true,
    v190_safe_service_inject: true,
    v190_cold_session_inspect: true,
    v190_follow_dsh_active_switch: true,
    v190_provider_migrate: true,
    v190_model_probe: true,
    v190_llm_retry_proactive_failover: true,
    v190_platform_direct_switch: true,
    v190_cooldown_reset_parse: true,
    v110_inferred_container_templates: true,
    v110_quota_retry_and_grace: true,
    v110_zombie_cleanup: true,
    v110_already_solved_and_http_sync: true,
    v110_agent0_circuit_breaker: true,
    v110_wake_session_model_sync: true,
    v110_full_roster_resume_and_subagents: true,
    v110_enhanced_start_all: true,
    v110_switch_debounce_no_abort: true,
    reasoning_effort_control: true,
    dasctf2026_router_archetypes: true,
    dynamic_perf_governor: true,
    universal_ctf_categories: true,
    solver_secret_platform_guard: true,
    memory_only_adapter_auth: true,
    per_category_quota_and_live_sync: true,
    full_challenge_edit_delete: true,
    zero_window_confirm: true,
    dsh_040_compat: true,
    python: pyPath,
  }))
} finally {
  await closeServer(platformServer)
  await closeServer(cdnServer)
  if (origHome === undefined) delete process.env.DSH_HOME
  else process.env.DSH_HOME = origHome
  fs.rmSync(tmpHome, { recursive: true, force: true })
  fs.rmSync(tmpRoot, { recursive: true, force: true })
}
