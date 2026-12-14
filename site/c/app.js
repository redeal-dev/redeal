import { parseStrict, serialize, toJCSBytes, mkObj, get, hexEncode } from '../jcs-bigint.js'
import {
  hexDecodeLower,
  sha256Bytes,
  utf8Bytes,
  concatBytes,
  commitmentOf,
} from '../jcs-bigint.js'
import { ml_dsa65 } from '../vendor/post-quantum/ml-dsa.js'

const root = document.getElementById('app')
const certSeg = location.pathname.split('/').filter(Boolean).pop() || ''
const certId = certSeg.startsWith('c_') ? certSeg : ''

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

function str(map, key) {
  const v = get(map, key)
  return typeof v === 'string' ? v : null
}

function num(map, key) {
  const v = get(map, key)
  if (typeof v === 'bigint') return Number(v)
  return typeof v === 'number' ? v : null
}

function arrVal(map, key) {
  const v = get(map, key)
  return Array.isArray(v) ? v : []
}

function eqArr(a, b) {
  const ok = Array.isArray(a) && Array.isArray(b) && a.length === b.length
  return ok && a.every((v, i) => v === b[i])
}

function hasOnlyKeys(map, allowed) {
  if (!(map instanceof Map)) return false
  const set = allowed instanceof Set ? allowed : new Set(allowed)
  for (const k of map.keys()) {
    if (!set.has(k)) return false
  }
  return true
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

function scaleOf(unit) {
  return unit && unit.endsWith('_CENTS') ? 2 : 0
}

function fmtUnits(value, unit) {
  if (scaleOf(unit) === 0) return value.toString() + (unit ? ' ' + unit : '')
  const neg = value < 0n
  const abs = neg ? -value : value
  const whole = abs / 100n
  const frac = (abs % 100n).toString().padStart(2, '0')
  return (neg ? '-' : '') + whole.toString() + '.' + frac + (unit ? ' ' + unit : '')
}

function safeIso(ts) {
  const d = new Date(ts * 1000)
  return Number.isFinite(d.getTime()) ? d.toISOString() : String(ts)
}

function validHexBytes(text, minBytes, maxBytes) {
  if (typeof text !== 'string') return false
  try {
    const bytes = hexDecodeLower(text)
    return bytes.length >= minBytes && bytes.length <= maxBytes
  } catch {
    return false
  }
}

function apiErrText(data, res) {
  const code = data ? str(data, 'error') : null
  const msg = data ? str(data, 'message') : null
  const head = code || 'HTTP ' + (res ? res.status : '?')
  return msg ? head + ': ' + msg : head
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

function printable(s) {
  return (
    typeof s === 'string' &&
    s.trim().length > 0 &&
    !/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(s)
  )
}

function unitOk(u) {
  return typeof u === 'string' && /^[\x21-\x7e]{1,32}$/.test(u)
}

const MAX_BID = 4611686018427387903n

function checkFlip(cert, result, parties, failures) {
  const props = arrVal(cert, 'properties')
  if (!eqArr(props, ['verifiability', 'commit_reveal_randomness'])) {
    failures.push('flip properties mismatch')
  }
  const candidates = arrVal(result, 'candidates')
  const candOk =
    candidates.length >= 2 &&
    candidates.length <= 128 &&
    candidates.every((c) => printable(c) && utf8Bytes(c).length <= 64)
  if (!candOk) {
    failures.push('flip candidates invalid')
  } else {
    for (let i = 1; i < candidates.length; i++) {
      if (cmpUtf8(candidates[i - 1], candidates[i]) >= 0) failures.push('candidates unsorted')
    }
  }
  const pick = num(result, 'pick')
  const pickOk = pick != null && pick >= 1 && candOk && pick <= candidates.length
  if (!pickOk) failures.push('flip pick invalid')
  const flipKeys = ['method', 'winner', 'selected', 'candidates', 'pick', 'entropy', 'reveals']
  if (
    !hasOnlyKeys(result, flipKeys) ||
    str(result, 'method') !== 'fisher_yates_sha256' ||
    result.size !== 7
  ) {
    failures.push('flip method/keys invalid')
  }
  const reveals = arrVal(result, 'reveals')
  if (reveals.length !== parties.length) failures.push('flip reveals count mismatch')
  const nonces = []
  let noncesOk = reveals.length === parties.length
  const revKeys = ['index', 'nonce', 'salt']
  for (let i = 0; i < reveals.length; i++) {
    const rv = reveals[i]
    if (!hasOnlyKeys(rv, revKeys) || rv.size !== 3) {
      failures.push('reveal invalid at ' + i)
      noncesOk = false
      continue
    }
    if (num(rv, 'index') !== i) failures.push('reveal index mismatch at ' + i)
    const party = parties[i]
    if (party instanceof Map && get(party, 'did_not_bid') === true) {
      failures.push('did_not_bid party in flip reveals')
    }
    const nonce = str(rv, 'nonce')
    const salt = str(rv, 'salt')
    if (!validHexBytes(nonce, 16, 64) || !validHexBytes(salt, 16, 64)) {
      failures.push('reveal nonce or salt invalid at ' + i)
      noncesOk = false
      continue
    }
    nonces.push(nonce)
    const expCom = party instanceof Map ? str(party, 'commitment') : null
    if (!expCom || commitmentOf(mkObj([['nonce', nonce]]), salt) !== expCom) {
      failures.push('reveal commitment mismatch at ' + i)
    }
  }
  if (nonces.length !== reveals.length) noncesOk = false
  let entropy = null
  if (noncesOk) {
    const parts = [utf8Bytes('redeal/flip-entropy:' + (str(cert, 'deal_id') || ''))]
    for (const nonce of nonces) {
      const raw = hexDecodeLower(nonce)
      parts.push(new Uint8Array([raw.length >> 8, raw.length & 255]))
      parts.push(raw)
    }
    entropy = sha256Bytes(concatBytes(parts))
    if ('sha256:' + hexEncode(entropy) !== str(result, 'entropy')) {
      failures.push('flip entropy mismatch')
    }
  }
  if (entropy && candOk && pickOk) {
    const work = [...candidates]
    const steps = Math.min(pick, work.length - 1)
    for (let k = 0; k < steps; k++) {
      const stepInput = concatBytes([
        utf8Bytes('redeal/flip-step:'),
        entropy,
        utf8Bytes(':' + k),
      ])
      const digest = sha256Bytes(stepInput)
      let rem = 0
      for (const byte of digest) rem = (rem * 256 + byte) % (work.length - k)
      const tmp = work[k]
      work[k] = work[k + rem]
      work[k + rem] = tmp
    }
    if (!eqArr(arrVal(result, 'selected'), work.slice(0, pick))) {
      failures.push('flip selected mismatch')
    }
    if (str(result, 'winner') !== work[0]) failures.push('flip winner mismatch')
  }
}

function hasSha256(v) {
  return typeof v === 'string' && v.startsWith('sha256:') && validHexBytes(v.slice(7), 32, 32)
}

function structuralChecks(cert, failures) {
  const outcome = str(cert, 'outcome')
  if (outcome !== 'COMPUTED' && outcome !== 'VOID') failures.push('outcome invalid')
  const mech = str(cert, 'mechanism') || ''
  const expected = {
    'auction.v1': ['sealed_bidding'],
    'settle.v1': ['sealed_offers', 'individual_rationality', 'budget_balance'],
    'flip.v1': ['verifiability', 'commit_reveal_randomness'],
  }
  if (!Object.hasOwn(expected, mech)) failures.push('unknown mechanism')
  const certKeys = [
    'cert_version',
    'cert_id',
    'deal_id',
    'outcome',
    'mechanism',
    'parties',
    'result',
    'properties',
    'timing',
    'signature',
    'terms_hash',
    'external_ref',
  ]
  if (outcome === 'VOID') certKeys.push('void_flakers')
  if (!hasOnlyKeys(cert, certKeys)) failures.push('unexpected certificate keys')
  const cid = str(cert, 'cert_id')
  const did = str(cert, 'deal_id')
  const validId = (p, v) => Boolean(v && v.startsWith(p) && validHexBytes(v.slice(2), 32, 32))
  if (!validId('c_', cid)) failures.push('cert_id invalid')
  if (!validId('d_', did)) failures.push('deal_id invalid')
  if (cert.has('terms_hash') && !hasSha256(get(cert, 'terms_hash'))) {
    failures.push('terms_hash bad')
  }
  const er = get(cert, 'external_ref')
  if (er !== undefined && (!printable(er) || utf8Bytes(er).length > 128)) {
    failures.push('external_ref invalid')
  }
  const pRaw = get(cert, 'parties')
  const pOk =
    Array.isArray(pRaw) &&
    (mech === 'settle.v1' ? pRaw.length === 2 : pRaw.length >= 2 && pRaw.length <= 64)
  if (!pOk) failures.push('parties invalid')
  const parties = Array.isArray(pRaw) ? pRaw : []
  const seen = new Set()
  let active = 0
  for (let i = 0; i < parties.length; i++) {
    const party = parties[i]
    if (!(party instanceof Map)) {
      failures.push('party invalid')
      continue
    }
    const idx = num(party, 'index')
    const lab = str(party, 'label')
    if (idx !== i) failures.push('parties not in index order')
    if (!lab || !printable(lab) || lab.trim() !== lab || utf8Bytes(lab).length > 64 ||
      seen.has(lab)) {
      failures.push('party label invalid')
    }
    if (lab) seen.add(lab)
    const rl = get(party, 'role')
    if (mech === 'settle.v1' ? rl !== (i ? 'seller' : 'buyer') : party.has('role')) {
      failures.push('party role invalid')
    }
    const dnb = get(party, 'did_not_bid')
    if (dnb !== undefined && (dnb !== true || mech !== 'auction.v1')) {
      failures.push('did_not_bid invalid')
    }
    const pKeys = ['index', 'label']
    if (mech === 'settle.v1') pKeys.push('role')
    pKeys.push(dnb === true ? 'did_not_bid' : 'commitment')
    if (!hasOnlyKeys(party, pKeys)) failures.push('unexpected party keys')
    if (dnb === true) {
      if (party.has('commitment')) failures.push('dnb has commitment')
    } else {
      active++
      const cm = get(party, 'commitment')
      if (cm !== undefined && !hasSha256(cm)) failures.push('commitment invalid')
      else if (cm === undefined) failures.push('missing commitment')
    }
  }
  const t = get(cert, 'timing')
  const rc = t instanceof Map ? get(t, 'reveals_closed_at') : null
  const tKeys = ['created_at', 'commits_closed_at', 'computed_at']
  if (outcome === 'COMPUTED') tKeys.push('reveals_closed_at')
  const ts =
    t instanceof Map ? ['created_at', 'commits_closed_at', 'computed_at'].map((k) => get(t, k)) : []
  const tOk =
    hasOnlyKeys(t, tKeys) &&
    ts.every((v) => typeof v === 'bigint') &&
    (outcome === 'COMPUTED'
      ? typeof rc === 'bigint' && ts[0] <= ts[1] && ts[1] <= rc && rc <= ts[2]
      : !t.has('reveals_closed_at') && ts[0] <= ts[1] && ts[1] <= ts[2])
  if (!tOk) failures.push('timing invalid')
  const result = get(cert, 'result')
  const props = get(cert, 'properties')
  if (outcome === 'VOID') {
    if (active < 2) failures.push('VOID active parties < 2')
    if (result !== null || !Array.isArray(props) || props.length !== 0) {
      failures.push('VOID fields invalid')
    }
    const fl = get(cert, 'void_flakers')
    if (!Array.isArray(fl) || !fl.length) {
      failures.push('void_flakers missing')
      return
    }
    let prev = -1
    const flakerKeys = ['index', 'label', 'commitment']
    for (const f of fl) {
      const ix = f instanceof Map ? num(f, 'index') : null
      const pt = ix != null ? parties[ix] : null
      if (
        !hasOnlyKeys(f, flakerKeys) ||
        f.size !== 3 ||
        ix == null ||
        ix <= prev ||
        !(pt instanceof Map) ||
        get(pt, 'did_not_bid') === true ||
        str(f, 'label') !== str(pt, 'label') ||
        str(f, 'commitment') !== str(pt, 'commitment')
      ) {
        failures.push('void_flaker invalid')
      } else {
        prev = ix
      }
    }
    return
  }
  if (cert.has('void_flakers') || !(result instanceof Map) || !active) {
    failures.push('COMPUTED fields invalid')
    return
  }
  if (Object.hasOwn(expected, mech) && !eqArr(arrVal(cert, 'properties'), expected[mech])) {
    failures.push('properties mismatch for mechanism')
  }
  const resOutcome = str(result, 'outcome')
  const inBid = (v) => typeof v === 'bigint' && v >= 0n && v <= MAX_BID
  const unit = str(result, 'unit')
  const mc = num(result, 'min_commits')
  if (mech === 'auction.v1') {
    const dir = str(result, 'direction')
    const qc = num(result, 'qualifying_count')
    const hasBound = result.has('bound')
    const bound = get(result, 'bound')
    const aucKeys = [
      'method',
      'direction',
      'outcome',
      'winner',
      'winner_index',
      'price',
      'unit',
      'min_commits',
      'bid_count',
      'qualifying_count',
      'bound',
    ]
    if (
      !hasOnlyKeys(result, aucKeys) ||
      str(result, 'method') !== 'sealed_auction' ||
      !unitOk(unit) ||
      (dir !== 'forward' && dir !== 'reverse') ||
      mc == null ||
      mc < 2 ||
      mc > parties.length ||
      active < mc ||
      num(result, 'bid_count') !== active ||
      qc == null ||
      qc < 0 ||
      qc > active ||
      (hasBound && !inBid(bound))
    ) {
      failures.push('auction params invalid')
    }
    if (!hasBound && qc !== active) {
      failures.push('unbounded qualifying_count != bid_count')
    }
    if (resOutcome === 'awarded') {
      const pr = get(result, 'price')
      const wi = num(result, 'winner_index')
      const wp = wi != null ? parties[wi] : null
      const boundOk =
        !hasBound || !inBid(bound) || !inBid(pr) || (dir === 'reverse' ? pr <= bound : pr >= bound)
      if (
        !(wp instanceof Map) ||
        get(wp, 'did_not_bid') === true ||
        str(result, 'winner') !== str(wp, 'label') ||
        !inBid(pr) ||
        qc == null ||
        qc < 1 ||
        !boundOk
      ) {
        failures.push('awarded winner/price invalid')
      }
    } else if (resOutcome === 'no_award') {
      if (
        ['winner', 'winner_index', 'price'].some((k) => get(result, k) !== null) ||
        qc !== 0 ||
        !hasBound
      ) {
        failures.push('no_award invalid')
      }
    } else {
      failures.push('auction outcome invalid')
    }
  }
  if (mech === 'settle.v1') {
    const settleKeys = ['method', 'outcome', 'price', 'unit']
    if (
      !hasOnlyKeys(result, settleKeys) ||
      str(result, 'method') !== 'double_blind_midpoint' ||
      !unitOk(unit)
    ) {
      failures.push('settle params invalid')
    }
    if (resOutcome === 'settled') {
      if (!inBid(get(result, 'price'))) failures.push('settled price invalid')
    } else if (resOutcome === 'no_deal') {
      if (get(result, 'price') !== null) failures.push('no_deal price must be null')
    } else {
      failures.push('settle outcome invalid')
    }
  }
  if (mech === 'flip.v1') checkFlip(cert, result, parties, failures)
}

function verifyWithKeys(cert, candidates) {
  const failures = []
  if (str(cert, 'cert_version') !== '2') failures.push('cert_version is not 2')
  const sigText = str(cert, 'signature')
  let sig = null
  if (!sigText || !sigText.startsWith('mldsa65:')) {
    failures.push('signature missing or malformed')
  } else {
    try {
      const b = hexDecodeLower(sigText.slice(8))
      if (b.length !== 3309) throw new Error('sig len')
      sig = b
    } catch {
      failures.push('signature hex invalid')
    }
  }
  const seenKeys = new Set()
  const rawKeys = []
  let matched = null
  let fingerprint = null
  for (const cand of candidates) {
    const pk = cand.pubkey
    if (
      typeof pk !== 'string' ||
      !pk.startsWith('mldsa65:') ||
      !validHexBytes(pk.slice(8), 1952, 1952) ||
      seenKeys.has(pk)
    ) {
      failures.push('invalid or duplicate pubkey')
      continue
    }
    seenKeys.add(pk)
    rawKeys.push([cand, hexDecodeLower(pk.slice(8))])
  }
  if (sig) {
    const payload = new Map(cert)
    payload.delete('signature')
    let msg = null
    try {
      msg = toJCSBytes(payload)
    } catch {
      failures.push('payload cannot be canonicalized')
    }
    if (msg) {
      for (const [cand, pk] of rawKeys) {
        try {
          if (ml_dsa65.verify(sig, msg, pk) === true) {
            matched = cand
            fingerprint = 'sha256:' + hexEncode(sha256Bytes(pk))
            break
          }
        } catch {
          continue
        }
      }
    }
  }
  if (!matched) failures.push('signature verification failed')
  structuralChecks(cert, failures)
  return { failures, matched, fingerprint }
}

function outcomeText(cert) {
  const result = get(cert, 'result')
  if (result === null) return 'Outcome: VOID — No result'
  if (!(result instanceof Map)) return 'Outcome: ' + (str(cert, 'outcome') || '')
  const resOut = str(result, 'outcome')
  const parts = ['Outcome: ' + (resOut || str(cert, 'outcome') || '')]
  const winner = get(result, 'winner')
  if (typeof winner === 'string') {
    parts.push('Winner: ' + winner)
  }
  const selected = arrVal(result, 'selected')
  if (selected.length) parts.push('Selected: ' + selected.join(', '))
  const price = get(result, 'price')
  const unit = str(result, 'unit') || ''
  if (typeof price === 'bigint') {
    parts.push('Price: ' + fmtUnits(price, unit))
  } else if (price === null && resOut !== 'no_award' && resOut !== 'no_deal') {
    parts.push('No price')
  }
  return parts.join('. ')
}

function partiesTable(cert) {
  const table = el('table')
  const head = el('tr')
  for (const l of ['Index', 'Label', 'Role', 'Commitment', 'Did not bid']) {
    head.append(el('th', l))
  }
  table.append(head)
  for (const p of arrVal(cert, 'parties')) {
    if (!(p instanceof Map)) continue
    const row = el('tr')
    const cols = [
      String(num(p, 'index')),
      str(p, 'label') || '',
      str(p, 'role') || '—',
      str(p, 'commitment') || '—',
      get(p, 'did_not_bid') === true ? 'yes' : 'no',
    ]
    row.append(...cols.map((t) => el('td', t)))
    table.append(row)
  }
  return table
}

function checkerPanel(cert, pfx) {
  const box = el('div')
  box.append(el('h3', 'Check a commitment'))
  box.append(para('Paste one party input and salt to compare its commitment.'))
  const addF = (t, id, n) => {
    n.id = pfx + id
    box.append(labeled(t, n.id), n)
    return n
  }
  const select = addF('Party index', 'checker-index', el('select'))
  for (const p of arrVal(cert, 'parties')) {
    if (!(p instanceof Map)) continue
    const opt = el('option', str(p, 'label') || '')
    opt.value = String(num(p, 'index'))
    select.append(opt)
  }
  const inputBox = addF('Input JSON', 'checker-input', el('textarea'))
  const saltBox = addF('Salt (hex)', 'checker-salt', el('input'))
  saltBox.type = 'text'
  const out = para('')
  out.id = pfx + 'checker-result'
  box.append(
    btn('Check commitment', () => {
      try {
        const salt = saltBox.value.trim()
        if (!validHexBytes(salt, 16, 64)) {
          out.textContent = 'Invalid salt: expected 16 to 64 lowercase hex bytes.'
          return
        }
        const parsed = parseStrict(inputBox.value)
        if (!(parsed instanceof Map)) throw new Error('input must be an object')
        const computed = commitmentOf(parsed, salt)
        const wanted = Number(select.value)
        const pt = arrVal(cert, 'parties').find(
          (p) => p instanceof Map && num(p, 'index') === wanted,
        )
        const exp = pt ? str(pt, 'commitment') : null
        out.textContent = !exp
          ? 'Mismatch: no commitment. ' + computed
          : computed === exp
            ? 'Match. ' + computed
            : 'Mismatch: ' + computed + ' != ' + exp
      } catch (err) {
        out.textContent = 'Could not check: ' + (err.code || 'invalid input')
      }
    }),
    out,
  )
  return box
}

function renderCert(container, cert, candidates, prefix, withChecker) {
  container.replaceChildren()
  const { failures, matched, fingerprint } = verifyWithKeys(cert, candidates)
  const valid = failures.length === 0
  const banner = el('div', '', valid ? 'valid' : 'invalid')
  banner.id = prefix + '-banner'
  if (!valid) {
    banner.textContent = 'INVALID — ' + failures.join('; ')
  } else if (prefix === 'online') {
    banner.textContent = 'VERIFIED — signature valid (server-supplied key)'
  } else {
    banner.textContent = 'VERIFIED — signature valid'
  }
  let originText = 'No verifying pubkey matched.'
  if (matched && valid && prefix === 'online') {
    originText =
      'Key fetched from this server (origin: ' +
      matched.origin +
      ', fingerprint: ' +
      fingerprint +
      '). Compare this fingerprint against an out-of-band source or verify offline below ' +
      'with a pinned public key.'
  } else if (matched && valid) {
    originText =
      'Verified with ' + matched.origin + ' pubkey (fingerprint: ' + fingerprint + ').'
  } else if (matched) {
    const src =
      prefix === 'online'
        ? 'server-supplied key (origin: ' + matched.origin + ', '
        : matched.origin + ' pubkey ('
    originText =
      'Signature matched ' +
      src +
      'fingerprint: ' +
      fingerprint +
      '), but certificate checks failed.'
  }
  const origin = para(originText)
  origin.id = prefix + '-origin'
  origin.className = 'notice'
  container.append(banner, origin, el('h3', 'Certificate'))
  const lines = el('ul')
  for (const [k, l] of [
    ['cert_id', 'Certificate'],
    ['deal_id', 'Deal'],
    ['outcome', 'Outcome'],
    ['mechanism', 'Mechanism'],
    ['terms_hash', 'Terms hash'],
    ['external_ref', 'External ref'],
  ]) {
    if (str(cert, k)) lines.append(el('li', l + ': ' + str(cert, k)))
  }
  container.append(lines, para(outcomeText(cert)))
  const props = arrVal(cert, 'properties')
  if (props.length) container.append(para('Properties: ' + props.join(', ')))
  const timing = get(cert, 'timing')
  if (timing instanceof Map) {
    const list = el('ul')
    for (const k of ['created_at', 'commits_closed_at', 'reveals_closed_at', 'computed_at']) {
      const ts = num(timing, k)
      if (ts != null) list.append(el('li', k + ': ' + safeIso(ts)))
    }
    container.append(list)
  }
  container.append(partiesTable(cert))
  const flakers = arrVal(cert, 'void_flakers')
  if (flakers.length) {
    container.append(el('h3', 'Void flakers'))
    const list = el('ul')
    for (const p of flakers) {
      if (!(p instanceof Map)) continue
      const row = '#' + num(p, 'index') + ' ' + (str(p, 'label') || '')
      list.append(el('li', row + ' ' + (str(p, 'commitment') || '')))
    }
    container.append(list)
  }
  container.append(btn('Download cert.json', () => downloadText('cert.json', serialize(cert))))
  if (withChecker) container.append(checkerPanel(cert, prefix === 'online' ? '' : prefix + '-'))
  return failures
}

function renderOfflinePanel(parent) {
  const box = el('div')
  box.id = 'offline-panel'
  box.append(el('h2', 'Verify offline'), para('Paste a certificate and public key.'))
  const certBox = el('textarea')
  certBox.id = 'offline-cert'
  const keyBox = el('input')
  keyBox.type = 'text'
  keyBox.id = 'offline-pubkey'
  const result = el('div')
  result.id = 'offline-result'
  box.append(
    labeled('Certificate JSON', 'offline-cert'),
    certBox,
    labeled('Public key (mldsa65:...)', 'offline-pubkey'),
    keyBox,
    btn('Verify', () => {
      try {
        const cert = parseStrict(certBox.value)
        if (!(cert instanceof Map)) throw new Error('certificate must be an object')
        const pk = [{ origin: 'supplied', pubkey: keyBox.value.trim() }]
        renderCert(result, cert, pk, 'offline', true)
      } catch (err) {
        result.replaceChildren()
        const b = el('div', 'INVALID — ' + (err.code || 'invalid certificate'), 'invalid')
        b.id = 'offline-banner'
        const o = para('No verifying pubkey matched.')
        o.id = 'offline-origin'
        o.className = 'notice'
        result.append(b, o)
      }
    }),
    result,
  )
  parent.append(box)
}

async function fetchParsed(path) {
  const res = await fetch(path)
  const text = await res.text()
  let data = null
  try {
    data = parseStrict(text)
  } catch {
    data = null
  }
  return { res, data }
}

async function loadOnline(box) {
  if (!certId) {
    box.append(para('No certificate id in URL. Verify offline below.'))
    return
  }
  box.append(para('Loading certificate...'))
  try {
    const certRes = await fetchParsed('/v1/certificates/' + certId)
    if (!certRes.res.ok || !(certRes.data instanceof Map)) {
      box.replaceChildren()
      box.append(para(apiErrText(certRes.data, certRes.res), 'error'))
      return
    }
    const candidates = []
    const sr = await fetchParsed('/v1/status')
    if (sr.res.ok && sr.data instanceof Map) {
      const cur = str(sr.data, 'current_pubkey')
      if (cur) candidates.push({ origin: 'current', pubkey: cur })
      for (const leg of arrVal(sr.data, 'legacy_pubkeys')) {
        if (!(leg instanceof Map) || !str(leg, 'pubkey')) continue
        const r = num(leg, 'retired_at')
        const lbl = r != null ? 'legacy (retired_at ' + r + ')' : 'legacy'
        candidates.push({ origin: lbl, pubkey: str(leg, 'pubkey') })
      }
    }
    if (!candidates.length) {
      box.replaceChildren()
      const msg = 'Could not load keys from /v1/status; verify offline below.'
      box.append(para(msg, 'error'))
      return
    }
    renderCert(box, certRes.data, candidates, 'online', true)
  } catch {
    box.replaceChildren()
    box.append(para('Could not reach the server to load this certificate.', 'error'))
  }
}

const onlineBox = el('div')
onlineBox.id = 'online-result'
root.append(onlineBox)
renderOfflinePanel(root)
loadOnline(onlineBox)
