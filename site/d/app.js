import {
  parseStrict,
  serialize,
  toJCSBytes,
  mkObj,
  get,
  hexEncode,
  sha256Hex,
  JcsError,
  b64urlEncode,
  b64urlDecode,
  utf8Bytes,
  commitmentOf,
} from '../jcs-bigint.js'
import { renderCreate } from './create.js'

const root = document.getElementById('app')
const remember = document.getElementById('remember')
const rememberRow = document.getElementById('remember-row')
const segs = location.pathname.split('/').filter(Boolean)
const dealId =
  segs.length > 1 && !(segs.length === 2 && segs[1] === 'index.html')
    ? segs[segs.length - 1]
    : ''
const MAX_BID = 4611686018427387903n

let timer = null
let gateMode = false
let skewSec = 0
let viewMode = ''
let sealState = null
let monitorState = null
let commitState = null
let tickSeq = 0

function el(tag, text, cls) {
  const node = document.createElement(tag)
  if (text != null) node.textContent = text
  if (cls) node.className = cls
  return node
}

function para(text, cls) {
  return el('p', text, cls)
}

function btn(label, fn) {
  const b = el('button', label)
  b.type = 'button'
  b.addEventListener('click', fn)
  return b
}

function labeled(text, id) {
  const lab = el('label', text)
  lab.htmlFor = id
  return lab
}

function clear() {
  viewMode = ''
  sealState = null
  monitorState = null
  commitState = null
  root.replaceChildren()
}

function str(map, key) {
  const v = get(map, key)
  return typeof v === 'string' ? v : null
}

function num(map, key) {
  const v = get(map, key)
  if (typeof v === 'bigint') return Number(v)
  return typeof v === 'number' ? v : null
}

function bigVal(map, key) {
  const v = get(map, key)
  return typeof v === 'bigint' ? v : null
}

function arrVal(map, key) {
  const v = get(map, key)
  return Array.isArray(v) ? v : []
}

function mapVal(v) {
  return v instanceof Map ? v : null
}

function localKey(token) {
  return sha256Hex(utf8Bytes(dealId + token))
}

function entryFromParts(token, input, salt) {
  const pairs = [['token', token]]
  if (input instanceof Map) pairs.push(['input', input])
  if (salt) pairs.push(['salt', salt])
  return mkObj(pairs)
}

function normalizeEntry(parsed, fallbackToken) {
  if (!(parsed instanceof Map)) return null
  const did = str(parsed, 'deal_id')
  if (did && did !== dealId) return null
  const token = str(parsed, 't') || str(parsed, 'invite_token') || str(parsed, 'token')
  const input = get(parsed, 'input') instanceof Map ? get(parsed, 'input') : get(parsed, 'i')
  const salt = str(parsed, 'salt') || str(parsed, 's')
  const tok = token || fallbackToken
  if (!tok || !/^(it|ct)_[0-9a-f]{64}$/.test(tok)) return null
  if (salt && (!/^[0-9a-f]{32,128}$/.test(salt) || salt.length % 2)) return null
  return entryFromParts(tok, input instanceof Map ? input : null, salt || null)
}

function parseRevealLink(text) {
  const idx = text.indexOf('#r=')
  if (idx < 0) return null
  const code = text.slice(idx + 3).split('&')[0]
  try {
    return normalizeEntry(parseStrict(b64urlDecode(code)), null)
  } catch {
    return null
  }
}

function writeEntry(entry) {
  const text = serialize(entry)
  try {
    sessionStorage.setItem(dealId, text)
  } catch {
    return
  }
  const token = str(entry, 'token')
  if (token && remember && remember.checked) {
    try {
      localStorage.setItem(localKey(token), text)
    } catch {
      return
    }
  }
}

function readStored(text) {
  if (!text) return null
  try {
    const v = parseStrict(text)
    return v instanceof Map && str(v, 'token') ? v : null
  } catch {
    return null
  }
}

function readEntry() {
  try {
    return readStored(sessionStorage.getItem(dealId))
  } catch {
    return null
  }
}

function readLocal(token) {
  if (!token) return null
  try {
    return readStored(localStorage.getItem(localKey(token)))
  } catch {
    return null
  }
}

function syncRemember() {
  if (!remember) return
  const e = readEntry()
  const tok = e ? str(e, 'token') : null
  remember.checked = Boolean(tok && readLocal(tok))
}

function wipeEntry(entry) {
  const token = entry ? str(entry, 'token') : null
  try {
    sessionStorage.removeItem(dealId)
  } catch {
    return
  }
  if (token) {
    try {
      localStorage.removeItem(localKey(token))
    } catch {
      return
    }
  }
  if (remember) remember.checked = false
}

function attachRemember() {
  if (!remember) return
  remember.addEventListener('change', () => {
    const entry = readEntry()
    if (!entry) return
    if (remember.checked) {
      writeEntry(entry)
    } else {
      const token = str(entry, 'token')
      if (token) {
        try {
          localStorage.removeItem(localKey(token))
        } catch {
          return
        }
      }
    }
  })
}

function handleFragment() {
  const hash = location.hash.startsWith('#') ? location.hash.slice(1) : location.hash
  if (!hash) return
  let entry = null
  if (hash.startsWith('r=')) {
    entry = parseRevealLink(location.hash)
  } else if (hash.startsWith('it_') || hash.startsWith('ct_')) {
    const found = hash.match(/(it|ct)_[0-9a-f]{64}/)
    if (found) {
      const current = readEntry()
      entry = current && str(current, 'token') === found[0] ? current : readLocal(found[0])
      if (!entry) entry = entryFromParts(found[0])
    }
  }
  if (entry) writeEntry(entry)
  try {
    history.replaceState(null, '', location.pathname)
  } catch {
    return
  }
}

function schedule(delay, depth) {
  clearTimeout(timer)
  const ms = typeof delay === 'number' ? delay : 5000 + Math.floor(Math.random() * 1000)
  timer = setTimeout(() => tick(depth || 0), ms)
}

function retryMs(res) {
  const base = 5000 + Math.floor(Math.random() * 1000)
  const raw = res && res.headers ? res.headers.get('Retry-After') : null
  const secs = parseInt(raw, 10)
  return Number.isFinite(secs) ? Math.max(base, secs * 1000) : base
}

function apiErrText(data, res) {
  const code = data ? str(data, 'error') : null
  const msg = data ? str(data, 'message') : null
  const head = code || 'HTTP ' + (res ? res.status : '?')
  return msg ? head + ': ' + msg : head
}

async function apiPost(path, token, bodyText) {
  const options = { method: 'POST', headers: { Authorization: 'Bearer ' + token } }
  if (bodyText != null) {
    options.headers['Content-Type'] = 'application/json'
    options.body = bodyText
  }
  const res = await fetch(path, options)
  const text = await res.text()
  let data = null
  try {
    data = parseStrict(text)
  } catch {
    data = null
  }
  return { res, data }
}

function adjNow() {
  return Math.floor(Date.now() / 1000) + skewSec
}

function deadlineLine(label, ts) {
  const remain = Math.max(0, ts - adjNow())
  return label + ': ' + new Date(ts * 1000).toISOString() + ' (' + remain + ' seconds remaining)'
}

function deadlinesBox(deal) {
  const box = el('div')
  const commitTs = num(deal, 'commit_deadline')
  const revealTs = num(deal, 'reveal_deadline')
  if (commitTs != null) box.append(para(deadlineLine('Commit deadline', commitTs)))
  if (revealTs != null) box.append(para(deadlineLine('Reveal deadline', revealTs)))
  return box
}

function partiesList(deal) {
  const list = el('ul')
  const yi = num(deal, 'your_party_index')
  for (const party of arrVal(deal, 'parties')) {
    if (!(party instanceof Map)) continue
    const idx = num(party, 'index')
    const label = (str(party, 'label') || '') + (yi != null && idx === yi ? ' (you)' : '')
    const bits = ['#' + idx, label]
    if (str(party, 'role')) bits.push('role ' + str(party, 'role'))
    bits.push('committed ' + (get(party, 'committed') === true ? 'yes' : 'no'))
    bits.push('revealed ' + (get(party, 'revealed') === true ? 'yes' : 'no'))
    if (get(party, 'did_not_bid') === true) bits.push('did not bid')
    list.append(el('li', bits.join(', ')))
  }
  return list
}

async function sha256File(file) {
  const bytes = new Uint8Array(await file.arrayBuffer())
  if (crypto.subtle) {
    return hexEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)))
  }
  return sha256Hex(bytes)
}

function scaleOf(unit) {
  return unit && unit.endsWith('_CENTS') ? 2 : 0
}

function fmtUnits(value, unit) {
  const scale = scaleOf(unit)
  if (scale === 0) return value.toString() + (unit ? ' ' + unit : '')
  const neg = value < 0n
  const abs = neg ? -value : value
  const whole = abs / 100n
  const frac = (abs % 100n).toString().padStart(2, '0')
  return (
    (neg ? '-' : '') + whole.toString() + '.' + frac + (unit ? ' ' + unit : '') + ' (' + value + ')'
  )
}

function parseDecimal(text, scale) {
  const t = (text || '').trim()
  if (!t) return { error: 'amount is empty' }
  if (!/^[0-9]+(\.[0-9]*)?$/.test(t)) return { error: 'use digits only, no sign' }
  const parts = t.split('.')
  const frac = parts.length > 1 ? parts[1] : ''
  if (parts.length > 1 && scale === 0) return { error: 'no decimal part for this unit' }
  if (frac.length > scale) return { error: 'too many decimal places for this unit' }
  const padded = (frac + '0'.repeat(scale)).slice(0, scale)
  let value = BigInt(parts[0]) * 10n ** BigInt(scale)
  if (padded) value += BigInt(padded)
  if (value > MAX_BID) return { error: 'amount out of range' }
  return { value }
}

function cmpUtf8(a, b) {
  const ea = utf8Bytes(a)
  const eb = utf8Bytes(b)
  const len = Math.min(ea.length, eb.length)
  for (let i = 0; i < len; i++) {
    if (ea[i] !== eb[i]) return ea[i] - eb[i]
  }
  return ea.length - eb.length
}

function downloadText(name, text) {
  const blob = new Blob([text], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const link = el('a')
  link.href = url
  link.download = name
  document.body.append(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

function renderGate(message) {
  tickSeq++
  gateMode = true
  clearTimeout(timer)
  document.title = 'Redeal deal'
  clear()
  const err = para(message || '', 'error')
  err.id = 'gate-error'
  const input = el('input')
  input.type = 'text'
  input.id = 'token-input'
  const file = el('input')
  file.type = 'file'
  file.id = 'receipt-input'
  file.accept = 'application/json,.json'
  file.addEventListener('change', async () => {
    const chosen = file.files && file.files[0]
    if (!chosen) return
    try {
      const entry = normalizeEntry(parseStrict(await chosen.text()), null)
      if (!entry) throw new JcsError('bad receipt')
      writeEntry(entry)
      syncRemember()
      gateMode = false
      tick()
    } catch {
      err.textContent = 'Could not read that receipt file.'
    }
  })
  root.append(
    el('h2', 'Enter your deal access'),
    para('Paste a token or reveal link, or upload receipt.json.'),
    labeled('Token or personal reveal link', 'token-input'),
    input,
    btn('Enter', () => {
      const val = input.value.trim()
      let entry = null
      if (val.includes('#r=')) {
        entry = parseRevealLink(val)
      } else {
        const found = val.match(/(it|ct)_[0-9a-f]{64}/)
        if (found) entry = readLocal(found[0]) || entryFromParts(found[0])
      }
      if (!entry) {
        err.textContent = 'Enter a valid token or reveal link.'
        return
      }
      writeEntry(entry)
      syncRemember()
      gateMode = false
      tick()
    }),
    labeled('Receipt file (receipt.json)', 'receipt-input'),
    file,
    err,
  )
}

function refreshBox(st, deal) {
  const d = deadlinesBox(deal)
  st.deadlines.replaceWith(d)
  st.deadlines = d
  const p = partiesList(deal)
  st.parties.replaceWith(p)
  st.parties = p
}

function renderMonitor(deal, heading, note, mode) {
  const mkey = (mode || heading) + ':' + (str(deal, 'state') || '')
  if (viewMode === 'monitor' && monitorState && monitorState.key === mkey) {
    clearPoll(monitorState.err)
    refreshBox(monitorState, deal)
    return false
  }
  clear()
  viewMode = 'monitor'
  root.append(el('h2', heading))
  if (note) root.append(para(note))
  const dlBox = deadlinesBox(deal)
  const ptList = partiesList(deal)
  const err = para('', 'error')
  err.id = 'monitor-error'
  root.append(dlBox, ptList, err)
  monitorState = { key: mkey, deadlines: dlBox, parties: ptList, err }
  return true
}

function renderTerminal(deal, entry) {
  tickSeq++
  wipeEntry(entry)
  clear()
  const state = str(deal, 'state') || ''
  const msgs = {
    CERTIFIED: ['Deal certified', 'This deal completed and is certified.'],
    VOID: ['Deal void', 'Void: a committed party did not reveal in time.'],
    EXPIRED: ['Deal expired', 'Expired at a deadline or restart. No blame.'],
    CANCELLED: ['Deal cancelled', 'Cancelled by creator before commits closed.'],
  }
  const [h, msg] = msgs[state] || ['Deal finished', '']
  root.append(el('h2', h), para('Deal: ' + dealId))
  if (msg) root.append(para(msg))
  const certId = str(deal, 'cert_id')
  if (certId) {
    const link = el('a', 'View certificate')
    link.href = '/c/' + certId
    root.append(link, para('Certificate: ' + certId))
  }
}

function renderHttpError(data, res, stop) {
  clear()
  root.append(
    el('h2', 'Could not load this deal'),
    para(apiErrText(data, res), 'error'),
    para(stop ? 'Enter a valid token to continue.' : 'Retrying automatically on the next poll.'),
    btn('Enter a different token', () => {
      wipeEntry(readEntry())
      renderGate()
    }),
  )
}

function clearPoll(e) {
  if (e.dataset.poll) {
    e.textContent = ''
    delete e.dataset.poll
  }
}

function renderRevealed(deal) {
  renderMonitor(
    deal,
    'You have revealed',
    'Waiting for remaining parties and certification.',
    'revealed',
  )
}

function renderCommitted(deal, entry) {
  const input = get(entry, 'input')
  const salt = str(entry, 'salt')
  const token = str(entry, 'token')
  const hasOpen = Boolean(input instanceof Map && salt && token)
  const entryText = hasOpen ? serialize(entry) : ''
  if (viewMode === 'committed' && commitState && commitState.entryText === entryText) {
    commitState.deal = deal
    commitState.entry = entry
    clearPoll(commitState.err)
    refreshBox(commitState, deal)
    return commitState.err
  }
  clear()
  viewMode = 'committed'
  root.append(el('h2', 'Your offer is sealed'))
  root.append(para('Your commitment is in. Keep your receipt until the reveal phase closes.'))
  const dlBox = deadlinesBox(deal)
  const ptList = partiesList(deal)
  root.append(dlBox, ptList)
  const err = para('', 'error')
  err.id = 'reveal-error'
  if (hasOpen) {
    root.append(para('Contains your sealed offer — store privately until reveal closes', 'secret'))
    const linkMap = mkObj([
      ['t', token],
      ['i', input],
      ['s', salt],
    ])
    const link = location.origin + '/d/' + dealId + '#r=' + b64urlEncode(toJCSBytes(linkMap))
    const linkBox = el('input')
    linkBox.type = 'text'
    linkBox.id = 'reveal-link'
    linkBox.readOnly = true
    linkBox.value = link
    root.append(labeled('Personal reveal link', 'reveal-link'), linkBox)
    const status = para('')
    status.id = 'copy-status'
    root.append(
      btn('Copy Personal Reveal Link', async () => {
        try {
          await navigator.clipboard.writeText(link)
          status.textContent = 'Personal reveal link copied.'
        } catch {
          status.textContent = 'Copy the reveal link from the box above.'
        }
      }),
    )
    root.append(status)
    root.append(
      btn('Download receipt.json', () => {
        const pairs = [
          ['deal_id', dealId],
          ['invite_token', token],
          ['commitment', commitmentOf(input, salt)],
          ['input', input],
          ['salt', salt],
        ]
        const yi = num(deal, 'your_party_index')
        if (yi != null) pairs.push(['party_index', BigInt(yi)])
        downloadText('receipt.json', serialize(mkObj(pairs)))
      }),
    )
  } else {
    root.append(para('This browser lacks your sealed opening. Paste your receipt below.'))
  }
  const recBox = el('textarea')
  recBox.id = 'recovery-input'
  root.append(
    labeled('Recover from receipt JSON or reveal link', 'recovery-input'),
    recBox,
    btn('Load opening', () => {
      try {
        const raw = recBox.value.trim()
        const curTok = str((commitState && commitState.entry) || entry, 'token')
        const rec = raw.includes('#r=')
          ? parseRevealLink(raw)
          : normalizeEntry(parseStrict(raw), curTok)
        if (
          !rec ||
          !(get(rec, 'input') instanceof Map) ||
          !str(rec, 'salt') ||
          str(rec, 'token') !== curTok
        ) {
          throw new JcsError('bad recovery')
        }
        writeEntry(rec)
        syncRemember()
        if (str(commitState.deal, 'state') === 'REVEALING') tick()
        else renderCommitted(commitState.deal, rec)
      } catch {
        delete err.dataset.poll
        err.textContent = 'Could not read that recovery text.'
      }
    }),
  )
  commitState = { deal, entry, hasOpen, entryText, deadlines: dlBox, parties: ptList, err }
  root.append(err)
  return err
}

function renderSeal(deal, entry) {
  const commitTs = num(deal, 'commit_deadline')
  const revealTs = num(deal, 'reveal_deadline')
  const showWarn =
    revealTs != null &&
    ((commitTs != null && revealTs - commitTs < 3600) || revealTs - adjNow() < 3600)
  if (viewMode === 'seal' && sealState) {
    sealState.deal = deal
    sealState.entry = entry
    clearPoll(sealState.err)
    refreshBox(sealState, deal)
    sealState.warn.hidden = !showWarn
    return
  }
  clear()
  viewMode = 'seal'
  root.append(el('h2', 'Seal your offer'))
  const params = mapVal(get(deal, 'params')) || new Map()
  const mechanism = str(deal, 'mechanism') || ''
  const unit = str(params, 'unit') || ''
  const details = el('ul')
  const addDetail = (text) => {
    if (text) details.append(el('li', text))
  }
  addDetail('Mechanism: ' + mechanism)
  const bound = bigVal(params, 'bound')
  for (const [s, l] of [
    [str(params, 'direction'), 'Direction'],
    [unit, 'Unit'],
    [bound != null ? fmtUnits(bound, unit) : '', 'Bound'],
    [num(params, 'min_commits') != null ? String(num(params, 'min_commits')) : '', 'Min commits'],
    [str(params, 'item'), 'Item'],
    [str(deal, 'terms_hash'), 'Terms hash'],
    [str(deal, 'external_ref') || str(params, 'external_ref'), 'External ref'],
  ]) {
    if (s) addDetail(l + ': ' + s)
  }
  const yi = num(deal, 'your_party_index')
  const parties = arrVal(deal, 'parties')
  const party = yi != null && parties[yi] instanceof Map ? parties[yi] : null
  if (party && str(party, 'label')) addDetail('Your party: ' + str(party, 'label'))
  if (party && str(party, 'role')) addDetail('Your role: ' + str(party, 'role'))
  if (mechanism === 'flip.v1') {
    const cands = arrVal(params, 'candidates').filter((c) => typeof c === 'string')
    const sorted = [...cands].sort(cmpUtf8)
    addDetail('Candidates: ' + sorted.join(', '))
    const pick = num(params, 'pick')
    addDetail('Pick: ' + (pick == null ? 1 : pick))
  }
  const dlBox = deadlinesBox(deal)
  const ptList = partiesList(deal)
  const warn = para('Warning: under 1 hour to reveal deadline. Seal promptly.', 'warning')
  warn.hidden = !showWarn
  root.append(details, dlBox, ptList)
  root.append(para('The creator cannot see your sealed offer before reveal.', 'notice'), warn)
  root.append(labeled('Statement of work file (optional, hashed locally)', 'sow-input'))
  const sow = el('input')
  sow.type = 'file'
  sow.id = 'sow-input'
  const sowOut = para('')
  sowOut.id = 'sow-hash'
  sow.addEventListener('change', async () => {
    const chosen = sow.files && sow.files[0]
    if (!chosen) return
    try {
      const hex = await sha256File(chosen)
      const t = str(deal, 'terms_hash')
      const ok = 'sha256:' + hex === t
      const tag = t ? (ok ? ' (matches terms_hash)' : ' (no match)') : ''
      sowOut.textContent = 'SHA-256: sha256:' + hex + tag
    } catch {
      sowOut.textContent = 'Local hashing failed.'
    }
  })
  root.append(sow, sowOut)
  let buildInput = null
  if (mechanism === 'flip.v1') {
    root.append(labeled('Your nonce (hex, 16 to 64 bytes)', 'nonce-input'))
    const nonce = el('input')
    nonce.type = 'text'
    nonce.id = 'nonce-input'
    root.append(
      nonce,
      btn('Generate nonce', () => {
        nonce.value = hexEncode(crypto.getRandomValues(new Uint8Array(32)))
      }),
    )
    buildInput = () => {
      const v = nonce.value.trim()
      if (!/^[0-9a-f]+$/.test(v) || v.length < 32 || v.length > 128 || v.length % 2) {
        return { error: 'Enter a lowercase hex nonce of 16 to 64 bytes.' }
      }
      return { value: mkObj([['nonce', v]]) }
    }
  } else {
    const keyName = mechanism === 'settle.v1' ? 'bound' : 'bid'
    const scale = scaleOf(unit)
    const prefix = keyName === 'bound' ? 'Your bound' : 'Your bid'
    root.append(labeled(prefix + ' (' + (unit || 'units') + ')', 'amount-input'))
    if (scale > 0) {
      root.append(
        para(
          'Enter major units with up to 2 decimals (e.g. 3800.00 = 380000 ' + unit + ').',
          'muted',
        ),
      )
    }
    const amount = el('input')
    amount.type = 'text'
    amount.id = 'amount-input'
    amount.inputMode = 'decimal'
    const preview = para('')
    preview.id = 'amount-preview'
    amount.addEventListener('input', () => {
      const p = parseDecimal(amount.value, scale)
      if (p.error) {
        preview.textContent = 'Invalid: ' + p.error
      } else {
        const s = p.value.toString()
        preview.textContent =
          scale > 0 ? fmtUnits(p.value, unit) + ' — Integer units: ' + s : 'Integer units: ' + s
      }
    })
    root.append(amount, preview)
    buildInput = () => {
      const p = parseDecimal(amount.value, scale)
      return p.error ? { error: p.error } : { value: mkObj([[keyName, p.value]]) }
    }
  }
  const sealErr = para('', 'error')
  sealErr.id = 'seal-error'
  sealState = { deal, entry, deadlines: dlBox, parties: ptList, warn, err: sealErr }
  const sealBtn = btn('Seal', async () => {
    const built = buildInput()
    if (built.error) {
      delete sealErr.dataset.poll
      sealErr.textContent = built.error
      return
    }
    clearTimeout(timer)
    tickSeq++
    delete sealErr.dataset.poll
    sealErr.textContent = ''
    const curDeal = (sealState && sealState.deal) || deal
    const prevEntry = readEntry() || (sealState && sealState.entry) || entry
    const token = str(prevEntry, 'token')
    const prevIn = get(prevEntry, 'input')
    const sameIn = prevIn instanceof Map && serialize(prevIn) === serialize(built.value)
    const salt =
      sameIn && str(prevEntry, 'salt')
        ? str(prevEntry, 'salt')
        : hexEncode(crypto.getRandomValues(new Uint8Array(32)))
    const fresh = entryFromParts(token, built.value, salt)
    writeEntry(fresh)
    const body = serialize(mkObj([['commitment', commitmentOf(built.value, salt)]]))
    sealBtn.disabled = true
    try {
      const { res, data } = await apiPost('/v1/deals/' + dealId + '/commit', token, body)
      if (!res.ok) {
        sealErr.textContent = apiErrText(data, res)
        const ec = str(data, 'error')
        const prevOk = prevIn instanceof Map && str(prevEntry, 'salt')
        if (res.status === 409 && ec === 'ALREADY_COMMITTED') {
          writeEntry(prevOk ? prevEntry : entryFromParts(token))
          tick()
          return
        }
        if (res.status === 400 || res.status === 409) writeEntry(entryFromParts(token))
        if (res.status === 409) tick()
        else schedule(res.status === 429 || res.status === 503 ? retryMs(res) : undefined, 0)
        return
      }
      tickSeq++
      renderCommitted(curDeal, fresh)
      schedule(200, 0)
    } catch {
      sealErr.textContent = 'Network error while sealing. Try again.'
      schedule(undefined, 0)
    } finally {
      sealBtn.disabled = false
    }
  })
  root.append(sealBtn, sealErr)
}

async function attemptReveal(deal, entry, errPara, depth) {
  const token = str(entry, 'token')
  const body = serialize(
    mkObj([
      ['input', get(entry, 'input')],
      ['salt', str(entry, 'salt')],
    ]),
  )
  try {
    const { res, data } = await apiPost('/v1/deals/' + dealId + '/reveal', token, body)
    if (res.ok) return { next: 'fast' }
    const code = data ? str(data, 'error') : null
    const clash = ['DEAL_VOID', 'DEAL_EXPIRED', 'INVALID_STATE'].includes(code)
    if (res.status === 409 && clash) return { next: depth < 2 ? 'refetch' : 'poll' }
    if (res.status === 429 || res.status === 503) {
      if (errPara) errPara.textContent = apiErrText(data, res) + ' (retrying...)'
      return { next: 'wait', delay: retryMs(res) }
    }
    if (errPara) errPara.textContent = apiErrText(data, res)
    return { next: 'poll' }
  } catch {
    if (errPara) errPara.textContent = 'Network error while revealing. Retrying on the next poll.'
    return { next: 'poll' }
  }
}

function keepErr() {
  return (
    (viewMode === 'seal' && document.getElementById('seal-error')) ||
    (viewMode === 'committed' && document.getElementById('reveal-error')) ||
    (viewMode === 'monitor' && document.getElementById('monitor-error'))
  )
}

async function tick(depth) {
  const seq = ++tickSeq
  const dep = depth || 0
  clearTimeout(timer)
  if (gateMode) return
  const first = readEntry()
  if (!first || !str(first, 'token')) {
    renderGate()
    return
  }
  let res = null
  let data = null
  try {
    const auth = { Authorization: 'Bearer ' + str(first, 'token') }
    res = await fetch('/v1/deals/' + dealId, { headers: auth })
    const text = await res.text()
    try {
      data = parseStrict(text)
    } catch {
      data = null
    }
  } catch {
    if (seq !== tickSeq || gateMode) return
    const msg = 'Could not reach the server. Retrying on the next poll.'
    const keep = keepErr()
    if (keep) {
      keep.dataset.poll = '1'
      keep.textContent = msg
    } else {
      clear()
      root.append(el('h2', 'Network error'), para(msg, 'error'))
    }
    schedule(undefined, 0)
    return
  }
  if (seq !== tickSeq || gateMode) return
  if (!res.ok || !(data instanceof Map)) {
    const unauth = Boolean(res && res.status === 401)
    const keep = !unauth && keepErr()
    const emsg = apiErrText(data, res) + ' (retrying...)'
    if (keep) {
      keep.dataset.poll = '1'
      keep.textContent = emsg
    } else {
      renderHttpError(data, res, unauth)
    }
    if (!unauth) {
      const waitMs = res && (res.status === 429 || res.status === 503) ? retryMs(res) : undefined
      schedule(waitMs, 0)
    }
    return
  }
  const serverNow = num(data, 'server_now')
  if (serverNow != null) skewSec = serverNow - Math.floor(Date.now() / 1000)
  const entry = readEntry() || first
  const state = str(data, 'state') || ''
  const token = str(entry, 'token') || ''
  const yi = num(data, 'your_party_index')
  const parties = arrVal(data, 'parties')
  const party = yi != null && parties[yi] instanceof Map ? parties[yi] : null
  if (token.startsWith('ct_')) {
    document.title = 'Creator monitor — Redeal'
  } else if (party && str(party, 'label')) {
    document.title = str(party, 'label') + ' — Redeal'
  } else {
    document.title = 'Redeal deal'
  }
  if (['CERTIFIED', 'VOID', 'EXPIRED', 'CANCELLED'].includes(state)) {
    renderTerminal(data, entry)
    return
  }
  const committed = party ? get(party, 'committed') === true : false
  const revealed = party ? get(party, 'revealed') === true : false
  if (token.startsWith('ct_')) {
    const fresh = renderMonitor(
      data,
      'Creator monitor',
      'Creator view. Progress updates automatically.',
      'creator',
    )
    if (fresh && state === 'OPEN') {
      const cerr = monitorState.err
      const cbtn = btn('Cancel Deal', async () => {
        cbtn.disabled = true
        clearTimeout(timer)
        tickSeq++
        delete cerr.dataset.poll
        cerr.textContent = ''
        try {
          const postUrl = '/v1/deals/' + dealId + '/cancel'
          const { res: cr, data: cd } = await apiPost(postUrl, token)
          if (!cr.ok) {
            cerr.textContent = apiErrText(cd, cr)
            schedule(undefined, 0)
            return
          }
          tick()
        } catch {
          cerr.textContent = 'Network error while cancelling.'
          schedule(undefined, 0)
        } finally {
          cbtn.disabled = false
        }
      })
      root.append(cbtn)
    }
    schedule(undefined, 0)
    return
  }
  if (party && get(party, 'did_not_bid') === true) {
    if (get(entry, 'input') || str(entry, 'salt')) {
      writeEntry(entryFromParts(token))
      syncRemember()
    }
    const note = 'You missed the commit deadline and were excluded from reveal.'
    renderMonitor(data, 'You did not bid', note)
    schedule(undefined, 0)
    return
  }
  const sealing = (state === 'OPEN' || state === 'COMMITTING') && !committed
  if (sealing && party) {
    renderSeal(data, entry)
    schedule(undefined, 0)
    return
  }
  const committedPhase = (state === 'OPEN' || state === 'COMMITTING') && committed
  if (committedPhase || (state === 'REVEALING' && !revealed)) {
    const errPara = renderCommitted(data, entry)
    const input = get(entry, 'input')
    if (state === 'REVEALING' && input instanceof Map && str(entry, 'salt')) {
      const out = await attemptReveal(data, entry, errPara, dep)
      if (seq !== tickSeq || gateMode) return
      if (out.next === 'fast') schedule(200, 0)
      else if (out.next === 'refetch') schedule(200, dep + 1)
      else if (out.next === 'wait') schedule(out.delay, 0)
      else schedule(undefined, 0)
    } else {
      schedule(undefined, 0)
    }
    return
  }
  if (state === 'REVEALING' && revealed) {
    renderRevealed(data)
    schedule(undefined, 0)
    return
  }
  renderMonitor(data, 'Deal progress', '')
  schedule(undefined, 0)
}

if (!dealId) {
  if (rememberRow) rememberRow.hidden = true
  if (remember) remember.disabled = true
  let strippedSecret = false
  if (/^#(it_|ct_|r=)/.test(location.hash)) {
    strippedSecret = true
    try {
      history.replaceState(null, '', location.pathname)
    } catch {
      /* ignore history failure */
    }
  }
  document.title = 'Create a deal — Redeal'
  const heading = document.querySelector('h1')
  if (heading) heading.textContent = 'Create a deal'
  const ui = {
    el,
    para,
    btn,
    labeled,
    scaleOf,
    fmtUnits,
    parseDecimal,
    apiErrText,
    downloadText,
    sha256File,
    str,
    num,
    arrVal,
  }
  renderCreate(root, ui, { strippedSecret })
} else {
  attachRemember()
  handleFragment()
  syncRemember()
  tick()
}
