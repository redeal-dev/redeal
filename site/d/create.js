import { mkObj, serialize, parseStrict, utf8Bytes } from '../jcs-bigint.js'

const BAD_CH = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/
const MAX_TTL_SUM = 7776000n

function isPrintable(s) {
  return typeof s === 'string' && s.length > 0 && s.trim().length > 0 && !BAD_CH.test(s)
}

function parseUint(raw) {
  const t = (raw || '').trim()
  if (!/^[0-9]+$/.test(t)) return null
  return BigInt(t)
}

function fmtDuration(secs) {
  const n = typeof secs === 'bigint' ? Number(secs) : secs
  if (!Number.isFinite(n) || n < 0) return ''
  if (n < 60) return n + 's'
  if (n < 3600) {
    const m = Math.floor(n / 60)
    const s = n % 60
    return s ? m + 'm ' + s + 's' : m + 'm'
  }
  if (n <= 86400 && n % 3600 === 0) return n / 3600 + 'h'
  const d = Math.floor(n / 86400)
  const h = Math.floor((n % 86400) / 3600)
  const m = Math.floor((n % 3600) / 60)
  const s = n % 60
  const out = []
  if (d) out.push(d + 'd')
  if (h) out.push(h + 'h')
  if (m) out.push(m + 'm')
  if (s) out.push(s + 's')
  return out.join(' ')
}

function safeIso(ts) {
  if (typeof ts !== 'number' || !Number.isFinite(ts)) return String(ts)
  const d = new Date(ts * 1000)
  return Number.isFinite(d.getTime()) ? d.toISOString() : String(ts)
}

function parseLines(raw) {
  return (raw || '')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
}

function checkStrings(items, maxBytes, minLen, maxLen, noun, dupErr) {
  if (items.length < minLen || items.length > maxLen) {
    return { error: noun + ' count must be between ' + minLen + ' and ' + maxLen + '.' }
  }
  const seen = new Set()
  for (const item of items) {
    if (!isPrintable(item) || utf8Bytes(item).length > maxBytes) {
      return { error: 'Each ' + noun + ' must be 1 to ' + maxBytes + ' printable UTF-8 bytes.' }
    }
    if (seen.has(item)) return { error: dupErr + ': ' + item }
    seen.add(item)
  }
  return { items }
}

function makeInput(id, value, cls, mode) {
  const inp = document.createElement('input')
  inp.type = 'text'
  inp.id = id
  if (value != null) inp.value = value
  if (cls) inp.className = cls
  if (mode) inp.inputMode = mode
  return inp
}

function makeSelect(id, options, selected) {
  const sel = document.createElement('select')
  sel.id = id
  for (const [val, label] of options) {
    const opt = document.createElement('option')
    opt.value = val
    opt.textContent = label
    if (val === selected) opt.selected = true
    sel.append(opt)
  }
  return sel
}

function makeLinkRow(ui, id, labelText, link) {
  const { el, para, btn, labeled } = ui
  const row = el('div')
  const box = makeInput(id, link, 'link-input')
  box.readOnly = true
  box.autocomplete = 'off'
  box.spellcheck = false
  const actions = el('div', null, 'row-actions')
  const status = el('span', '', 'muted')
  const copyBtn = btn('Copy', async () => {
    try {
      await navigator.clipboard.writeText(link)
      status.textContent = 'Copied.'
    } catch {
      box.focus()
      box.select()
      status.textContent = 'Select and copy the link above.'
    }
  })
  const open = el('a', 'Open')
  open.href = link
  open.target = '_blank'
  open.rel = 'noopener noreferrer'
  actions.append(copyBtn, open, status)
  row.append(labeled(labelText, id), box, actions)
  if (!labelText) row.append(para(''))
  return row
}

function validCreated(data, partyCount) {
  if (!(data instanceof Map)) return false
  const did = data.get('deal_id')
  const ct = data.get('creator_token')
  const st = data.get('state')
  if (typeof did !== 'string' || !/^d_[0-9a-f]{64}$/.test(did)) return false
  if (typeof ct !== 'string' || !/^ct_[0-9a-f]{64}$/.test(ct)) return false
  if (typeof st !== 'string' || !st) return false
  for (const k of ['server_now', 'commit_deadline', 'reveal_deadline']) {
    if (typeof data.get(k) !== 'bigint') return false
  }
  const parties = data.get('parties')
  if (!Array.isArray(parties) || parties.length !== partyCount) return false
  for (const p of parties) {
    if (!(p instanceof Map)) return false
    if (typeof p.get('index') !== 'bigint') return false
    const lbl = p.get('label')
    const it = p.get('invite_token')
    if (typeof lbl !== 'string' || !lbl) return false
    if (typeof it !== 'string' || !/^it_[0-9a-f]{64}$/.test(it)) return false
  }
  return true
}

function renderCreated(root, ui, data, meta) {
  const { el, para, btn, downloadText, str, num, arrVal } = ui
  root.replaceChildren()
  const nav = el('nav')
  const home = el('a', 'Home')
  home.href = '/'
  const verify = el('a', 'Verify certificate')
  verify.href = '/c/'
  nav.append(home, verify)
  const warn = para(
    'Save these private links now — tokens are shown once and cannot be recovered.',
    'secret',
  )
  const guide = para(
    'Share each invite link only with that party. Testing in multiple tabs? Keep each party ' +
      'tab open until the deal certifies so its browser session can auto-reveal.',
  )
  const dealId = str(data, 'deal_id')
  const creatorToken = str(data, 'creator_token')
  const serverNow = num(data, 'server_now')
  const commitTs = num(data, 'commit_deadline')
  const revealTs = num(data, 'reveal_deadline')
  const sum = el('ul')
  sum.append(
    el('li', 'Deal ID: ' + dealId),
    el('li', 'Mechanism: ' + meta.mechanism),
    el('li', 'State: ' + str(data, 'state')),
  )
  if (commitTs != null) {
    const rel =
      serverNow != null ? ' (in ' + fmtDuration(Math.max(0, commitTs - serverNow)) + ')' : ''
    sum.append(el('li', 'Commit deadline: ' + safeIso(commitTs) + rel))
  }
  if (revealTs != null) {
    const rel =
      serverNow != null ? ' (in ' + fmtDuration(Math.max(0, revealTs - serverNow)) + ')' : ''
    sum.append(el('li', 'Reveal deadline: ' + safeIso(revealTs) + rel))
  }
  const creatorRow = makeLinkRow(
    ui,
    'creator-link',
    'Creator monitor link (keep private)',
    location.origin + '/d/' + dealId + '#' + creatorToken,
  )
  const partyBox = el('div')
  for (const p of arrVal(data, 'parties')) {
    const idx = num(p, 'index')
    const role = str(p, 'role')
    const head = '#' + idx + ' ' + str(p, 'label') + (role ? ' (' + role + ')' : '')
    const row = makeLinkRow(
      ui,
      'party-link-' + idx,
      head,
      location.origin + '/d/' + dealId + '#' + str(p, 'invite_token'),
    )
    row.dataset.partyIndex = String(idx)
    partyBox.append(row)
  }
  const dlBtn = btn('Download deal.json', () => {
    const dl = new Map(data)
    dl.set('mechanism', meta.mechanism)
    dl.set('params', meta.params)
    if (meta.termsHash) dl.set('terms_hash', meta.termsHash)
    if (meta.externalRef) dl.set('external_ref', meta.externalRef)
    downloadText('deal.json', serialize(dl))
  })
  const resetBtn = btn('Create another deal', () => {
    resetBtn.hidden = true
    confirmRow.hidden = false
  })
  const confirmRow = el('div', null, 'row-actions')
  confirmRow.hidden = true
  confirmRow.append(
    para('Clear these one-time links and start a new deal?'),
    btn('Confirm new deal', () => renderCreate(root, ui)),
    btn('Keep links', () => {
      confirmRow.hidden = true
      resetBtn.hidden = false
    }),
  )
  root.append(
    nav,
    warn,
    guide,
    el('h2', 'Deal created'),
    sum,
    el('h2', 'Creator monitor'),
    creatorRow,
    el('h2', 'Party invite links'),
    partyBox,
    el('div', null, 'row-actions'),
    confirmRow,
  )
  root.lastElementChild.previousElementSibling.append(dlBtn, resetBtn)
}

export function renderCreate(root, ui, opts) {
  const { el, para, btn, labeled, scaleOf, fmtUnits, parseDecimal, apiErrText, sha256File } = ui
  root.replaceChildren()
  const nav = el('nav')
  const home = el('a', 'Home')
  home.href = '/'
  const verify = el('a', 'Verify certificate')
  verify.href = '/c/'
  nav.append(home, verify)
  root.append(
    nav,
    para(
      'Create a sealed deal to generate one-time creator and party invite links. To join an ' +
        'existing deal, open the /d/DEAL_ID#... link shared by the creator.',
    ),
  )
  if (opts && opts.strippedSecret) {
    root.append(
      para(
        'Your link was missing a deal ID, so the secret fragment was cleared from the ' +
          'address bar. Open the full /d/DEAL_ID#... link shared by the creator.',
        'warning',
      ),
    )
  }

  const form = el('form')
  form.id = 'create-form'
  form.noValidate = true
  const mechSel = makeSelect(
    'mechanism',
    [
      ['auction.v1', 'auction.v1 — Sealed-bid auction / RFQ'],
      ['settle.v1', 'settle.v1 — Double-blind settlement'],
      ['flip.v1', 'flip.v1 — Commit-reveal coinflip / sampling'],
    ],
    'auction.v1',
  )
  const mechFields = el('div')
  mechFields.id = 'mech-fields'

  const draft = {
    direction: 'reverse',
    unit: 'USD_CENTS',
    bound: '',
    parties: '',
    partiesDirty: false,
    minCommits: '',
    item: '',
    buyerLabel: 'buyer',
    sellerLabel: 'seller',
    candidates: '',
    pick: '',
  }

  const errEl = para('', 'error')
  errEl.id = 'create-error'

  function addUnitField(container) {
    const unitEl = makeInput('unit', draft.unit)
    const hint = para(
      'Printable ASCII, no spaces. Units ending in _CENTS use 2 decimal places ' +
        '(5000.00 = 500000 USD_CENTS) while other units use whole integers.',
      'muted',
    )
    unitEl.addEventListener('input', () => {
      draft.unit = unitEl.value
    })
    container.append(labeled('Unit', 'unit'), unitEl, hint)
    return unitEl
  }

  function renderMechFields() {
    const mech = mechSel.value
    mechFields.replaceChildren()
    errEl.textContent = ''
    if (mech === 'auction.v1') {
      const dirSel = makeSelect(
        'direction',
        [
          ['reverse', 'reverse — Lowest bid wins (RFQ)'],
          ['forward', 'forward — Highest bid wins'],
        ],
        draft.direction,
      )
      mechFields.append(labeled('Direction', 'direction'), dirSel)
      const unitEl = addUnitField(mechFields)
      const boundLab = labeled('Bound', 'bound')
      const boundEl = makeInput('bound', draft.bound, null, 'decimal')
      const preview = para('', 'muted')
      preview.id = 'bound-preview'
      const syncBound = () => {
        const dir = dirSel.value
        const u = unitEl.value.trim()
        const scale = scaleOf(u)
        const op = dir === 'forward' ? '>=' : '<='
        const head = dir === 'forward' ? 'Min qualifying bid / bound' : 'Max qualifying bid / bound'
        const uName = u || 'USD_CENTS'
        const ex =
          scale === 2
            ? 'major units e.g. 5000.00 = 500000 ' + uName
            : 'integer units e.g. 5000'
        boundLab.textContent = head + ' (optional — bids ' + op + ' bound qualify, ' + ex + ')'
        const raw = boundEl.value.trim()
        if (!raw) {
          preview.textContent = ''
          return
        }
        const p = parseDecimal(raw, scale)
        preview.textContent = p.error ? 'Invalid: ' + p.error : fmtUnits(p.value, u)
      }
      dirSel.addEventListener('change', () => {
        draft.direction = dirSel.value
        syncBound()
      })
      unitEl.addEventListener('input', syncBound)
      boundEl.addEventListener('input', () => {
        draft.bound = boundEl.value
        syncBound()
      })
      syncBound()
      const partiesEl = el('textarea')
      partiesEl.id = 'parties'
      partiesEl.value = draft.partiesDirty ? draft.parties : 'vendor_a\nvendor_b'
      partiesEl.addEventListener('input', () => {
        draft.parties = partiesEl.value
        draft.partiesDirty = true
      })
      const minEl = makeInput('min-commits', draft.minCommits, null, 'numeric')
      minEl.addEventListener('input', () => {
        draft.minCommits = minEl.value
      })
      const itemEl = makeInput('item', draft.item)
      itemEl.addEventListener('input', () => {
        draft.item = itemEl.value
      })
      mechFields.append(
        boundLab,
        boundEl,
        preview,
        labeled('Parties (one label per line, 2 to 64)', 'parties'),
        partiesEl,
        labeled('Min commits (optional)', 'min-commits'),
        minEl,
        para('Minimum committed parties required to reveal, default 2.', 'muted'),
        labeled('Item description (optional)', 'item'),
        itemEl,
      )
      return
    }
    if (mech === 'settle.v1') {
      const buyerEl = makeInput('buyer-label', draft.buyerLabel)
      buyerEl.addEventListener('input', () => {
        draft.buyerLabel = buyerEl.value
      })
      const sellerEl = makeInput('seller-label', draft.sellerLabel)
      sellerEl.addEventListener('input', () => {
        draft.sellerLabel = sellerEl.value
      })
      mechFields.append(
        labeled('Buyer label', 'buyer-label'),
        buyerEl,
        labeled('Seller label', 'seller-label'),
        sellerEl,
      )
      addUnitField(mechFields)
      const itemEl = makeInput('item', draft.item)
      itemEl.addEventListener('input', () => {
        draft.item = itemEl.value
      })
      mechFields.append(labeled('Item description (optional)', 'item'), itemEl)
      return
    }
    const partiesEl = el('textarea')
    partiesEl.id = 'parties'
    partiesEl.value = draft.partiesDirty ? draft.parties : 'alice\nbob'
    partiesEl.addEventListener('input', () => {
      draft.parties = partiesEl.value
      draft.partiesDirty = true
    })
    const candEl = el('textarea')
    candEl.id = 'candidates'
    candEl.value = draft.candidates
    candEl.addEventListener('input', () => {
      draft.candidates = candEl.value
    })
    const pickEl = makeInput('pick', draft.pick, null, 'numeric')
    pickEl.addEventListener('input', () => {
      draft.pick = pickEl.value
    })
    mechFields.append(
      labeled('Parties (one label per line, 2 to 64)', 'parties'),
      partiesEl,
      labeled('Candidates (optional, one per line — defaults to party labels)', 'candidates'),
      candEl,
      labeled('Pick count (optional, default 1)', 'pick'),
      pickEl,
    )
  }

  mechSel.addEventListener('change', renderMechFields)
  renderMechFields()

  const commitEl = makeInput('commit-ttl', '86400', null, 'numeric')
  const commitPrev = para('', 'muted')
  commitPrev.id = 'commit-ttl-preview'
  const revealEl = makeInput('reveal-ttl', '86400', null, 'numeric')
  const revealPrev = para('', 'muted')
  revealPrev.id = 'reveal-ttl-preview'
  const syncTtl = (inp, prev) => {
    const v = parseUint(inp.value)
    prev.textContent = v == null ? 'Invalid integer' : '= ' + fmtDuration(v)
  }
  commitEl.addEventListener('input', () => syncTtl(commitEl, commitPrev))
  revealEl.addEventListener('input', () => syncTtl(revealEl, revealPrev))
  syncTtl(commitEl, commitPrev)
  syncTtl(revealEl, revealPrev)

  const presets = el('div', null, 'ttl-presets')
  for (const [label, cVal, rVal] of [
    ['10m / 1h', '600', '3600'],
    ['24h / 24h', '86400', '86400'],
    ['7d / 24h', '604800', '86400'],
  ]) {
    presets.append(
      btn(label, () => {
        commitEl.value = cVal
        revealEl.value = rVal
        syncTtl(commitEl, commitPrev)
        syncTtl(revealEl, revealPrev)
      }),
    )
  }

  const details = el('details')
  details.append(el('summary', 'Optional metadata'))
  const refEl = makeInput('external-ref', '')
  const termsHashEl = makeInput('terms-hash', '', 'link-input')
  termsHashEl.autocomplete = 'off'
  termsHashEl.spellcheck = false
  const termsFileEl = el('input')
  termsFileEl.type = 'file'
  termsFileEl.id = 'terms-file'
  const fileStatus = para('', 'muted')
  fileStatus.id = 'terms-file-status'
  let hashSeq = 0
  let pendingHashSeq = 0
  termsHashEl.addEventListener('input', () => {
    hashSeq++
    pendingHashSeq = 0
    fileStatus.textContent = ''
  })
  termsFileEl.addEventListener('change', async () => {
    const chosen = termsFileEl.files && termsFileEl.files[0]
    termsFileEl.value = ''
    if (!chosen) return
    const seq = ++hashSeq
    pendingHashSeq = seq
    fileStatus.textContent = 'Hashing file locally...'
    try {
      const hex = await sha256File(chosen)
      if (seq === hashSeq) {
        termsHashEl.value = 'sha256:' + hex
        fileStatus.textContent = 'SHA-256 computed locally.'
      }
    } catch {
      if (seq === hashSeq) fileStatus.textContent = 'Local hashing failed.'
    } finally {
      if (seq === pendingHashSeq) pendingHashSeq = 0
    }
  })
  details.append(
    labeled('External reference (optional)', 'external-ref'),
    refEl,
    labeled('Terms hash (optional, sha256:...)', 'terms-hash'),
    termsHashEl,
    labeled('Terms file (optional, hashed locally in your browser — never uploaded)', 'terms-file'),
    termsFileEl,
    fileStatus,
  )

  const submitBtn = el('button', 'Create deal')
  submitBtn.type = 'submit'
  submitBtn.id = 'create-submit'

  function buildPayload() {
    const mech = mechSel.value
    const partyObjs = []
    const paramPairs = []
    let partyCount = 0
    if (mech === 'settle.v1') {
      const buyer = (document.getElementById('buyer-label').value || '').trim()
      const seller = (document.getElementById('seller-label').value || '').trim()
      const res = checkStrings([buyer, seller], 64, 2, 2, 'party label', 'Duplicate party label')
      if (res.error) return { error: res.error }
      partyObjs.push(mkObj([['label', buyer], ['role', 'buyer']]))
      partyObjs.push(mkObj([['label', seller], ['role', 'seller']]))
      partyCount = 2
      const unit = (document.getElementById('unit').value || '').trim()
      if (!/^[\x21-\x7e]{1,32}$/.test(unit)) {
        return { error: 'Unit must be 1 to 32 printable ASCII characters without spaces.' }
      }
      paramPairs.push(['unit', unit])
      const item = (document.getElementById('item').value || '').trim()
      if (item) {
        if (!isPrintable(item) || utf8Bytes(item).length > 256) {
          return { error: 'Item must be 1 to 256 printable UTF-8 bytes.' }
        }
        paramPairs.push(['item', item])
      }
    } else if (mech === 'auction.v1') {
      const dir = document.getElementById('direction').value
      const unit = (document.getElementById('unit').value || '').trim()
      if (!/^[\x21-\x7e]{1,32}$/.test(unit)) {
        return { error: 'Unit must be 1 to 32 printable ASCII characters without spaces.' }
      }
      paramPairs.push(['direction', dir], ['unit', unit])
      const boundRaw = (document.getElementById('bound').value || '').trim()
      if (boundRaw) {
        const parsed = parseDecimal(boundRaw, scaleOf(unit))
        if (parsed.error) return { error: 'Bound: ' + parsed.error }
        paramPairs.push(['bound', parsed.value])
      }
      const pRes = checkStrings(
        parseLines(document.getElementById('parties').value),
        64,
        2,
        64,
        'party label',
        'Duplicate party label',
      )
      if (pRes.error) return { error: pRes.error }
      for (const lbl of pRes.items) partyObjs.push(mkObj([['label', lbl]]))
      partyCount = pRes.items.length
      const minRaw = (document.getElementById('min-commits').value || '').trim()
      if (minRaw) {
        const mc = parseUint(minRaw)
        if (mc == null || mc < 2n || mc > BigInt(partyCount)) {
          return { error: 'Min commits must be an integer between 2 and ' + partyCount + '.' }
        }
        paramPairs.push(['min_commits', mc])
      }
      const item = (document.getElementById('item').value || '').trim()
      if (item) {
        if (!isPrintable(item) || utf8Bytes(item).length > 256) {
          return { error: 'Item must be 1 to 256 printable UTF-8 bytes.' }
        }
        paramPairs.push(['item', item])
      }
    } else {
      const pRes = checkStrings(
        parseLines(document.getElementById('parties').value),
        64,
        2,
        64,
        'party label',
        'Duplicate party label',
      )
      if (pRes.error) return { error: pRes.error }
      for (const lbl of pRes.items) partyObjs.push(mkObj([['label', lbl]]))
      partyCount = pRes.items.length
      const candRaw = (document.getElementById('candidates').value || '').trim()
      let candCount = partyCount
      if (candRaw) {
        const cRes = checkStrings(
          parseLines(candRaw),
          64,
          2,
          128,
          'candidate',
          'Duplicate candidate',
        )
        if (cRes.error) return { error: cRes.error }
        candCount = cRes.items.length
        paramPairs.push(['candidates', cRes.items])
      }
      const pickRaw = (document.getElementById('pick').value || '').trim()
      if (pickRaw) {
        const pk = parseUint(pickRaw)
        if (pk == null || pk < 1n || pk > BigInt(candCount)) {
          return { error: 'Pick must be an integer between 1 and ' + candCount + '.' }
        }
        paramPairs.push(['pick', pk])
      }
    }
    const cTtl = parseUint(commitEl.value)
    if (cTtl == null || cTtl < 10n) {
      return { error: 'Commit window must be an integer of at least 10 seconds.' }
    }
    const rTtl = parseUint(revealEl.value)
    if (rTtl == null || rTtl < 30n) {
      return { error: 'Reveal window must be an integer of at least 30 seconds.' }
    }
    if (cTtl + rTtl > MAX_TTL_SUM) {
      return { error: 'Commit + reveal window must not exceed 7776000 seconds (90 days).' }
    }
    const params = mkObj(paramPairs)
    const bodyPairs = [
      ['mechanism', mech],
      ['parties', partyObjs],
      ['params', params],
      ['commit_ttl_s', cTtl],
      ['reveal_ttl_s', rTtl],
    ]
    const termsHash = termsHashEl.value.trim()
    if (termsHash) {
      if (!/^sha256:[0-9a-f]{64}$/.test(termsHash)) {
        return { error: 'Terms hash must be sha256: followed by 64 lowercase hex characters.' }
      }
      bodyPairs.push(['terms_hash', termsHash])
    }
    const externalRef = refEl.value.trim()
    if (externalRef) {
      if (!isPrintable(externalRef) || utf8Bytes(externalRef).length > 128) {
        return { error: 'External reference must be 1 to 128 printable UTF-8 bytes.' }
      }
      bodyPairs.push(['external_ref', externalRef])
    }
    const bodyText = serialize(mkObj(bodyPairs))
    if (utf8Bytes(bodyText).length > 65536) {
      return { error: 'Request payload exceeds 65536 bytes.' }
    }
    return {
      bodyText,
      partyCount,
      meta: { mechanism: mech, params, termsHash, externalRef },
    }
  }

  let submitting = false
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault()
    if (submitting) return
    if (pendingHashSeq !== 0) {
      errEl.textContent = 'Wait for local terms file hashing to finish.'
      return
    }
    errEl.textContent = ''
    const built = buildPayload()
    if (built.error) {
      errEl.textContent = built.error
      return
    }
    submitting = true
    submitBtn.disabled = true
    mechSel.disabled = true
    let done = false
    try {
      const res = await fetch('/v1/deals', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: built.bodyText,
      })
      const text = await res.text()
      let data = null
      try {
        data = parseStrict(text)
      } catch {
        data = null
      }
      if (!res.ok) {
        let msg = apiErrText(data, res)
        if (res.status === 429 || res.status === 503) {
          const ra = parseInt(res.headers.get('Retry-After'), 10)
          if (Number.isFinite(ra) && ra > 0) msg += ' (retry after ' + ra + 's)'
        }
        errEl.textContent = msg
        return
      }
      if (!validCreated(data, built.partyCount)) {
        errEl.textContent = 'Unexpected server response.'
        return
      }
      done = true
      renderCreated(root, ui, data, built.meta)
    } catch {
      errEl.textContent = 'Network error while creating deal. Try again.'
    } finally {
      if (!done) {
        submitting = false
        submitBtn.disabled = false
        mechSel.disabled = false
      }
    }
  })

  form.append(
    labeled('Mechanism', 'mechanism'),
    mechSel,
    mechFields,
    labeled('Commit window (seconds)', 'commit-ttl'),
    commitEl,
    commitPrev,
    labeled('Reveal window (seconds)', 'reveal-ttl'),
    revealEl,
    revealPrev,
    presets,
    details,
    submitBtn,
    errEl,
  )
  root.append(form)
}
