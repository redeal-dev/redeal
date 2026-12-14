import { sha256 } from './vendor/hashes/sha2.js'

export class JcsError extends Error {
  constructor(code) {
    super(code)
    this.code = code
  }
}

const I64_MIN = -9223372036854775808n
const U64_MAX = 18446744073709551615n

function fail(code) {
  throw new JcsError(code)
}

export function mkObj(pairs) {
  const map = new Map(pairs)
  if (map.size !== pairs.length) fail('INVALID_JSON')
  return map
}

export function get(map, key) {
  return map instanceof Map ? map.get(key) : undefined
}

export function utf8Bytes(text) {
  return new TextEncoder().encode(text)
}

export function concatBytes(parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let off = 0
  for (const part of parts) {
    out.set(part, off)
    off += part.length
  }
  return out
}

export function hexEncode(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('')
}

export function hexDecodeLower(text) {
  if (typeof text !== 'string' || text.length % 2 || !/^[0-9a-f]*$/.test(text)) {
    fail('INVALID_HEX')
  }
  const out = new Uint8Array(text.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(text.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export function sha256Bytes(bytes) {
  return sha256(bytes)
}

export function sha256Hex(bytes) {
  return hexEncode(sha256(bytes))
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

export function b64urlEncode(bytes) {
  let out = ''
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i]
    const b = i + 1 < bytes.length ? bytes[i + 1] : 0
    const c = i + 2 < bytes.length ? bytes[i + 2] : 0
    out += B64[a >> 2] + B64[((a & 3) << 4) | (b >> 4)]
    if (i + 1 < bytes.length) out += B64[((b & 15) << 2) | (c >> 6)]
    if (i + 2 < bytes.length) out += B64[c & 63]
  }
  return out
}

export function b64urlDecode(text) {
  if (typeof text !== 'string' || text.length % 4 === 1) fail('INVALID_JSON')
  const vals = []
  for (const ch of text) {
    const idx = B64.indexOf(ch)
    if (idx < 0) fail('INVALID_JSON')
    vals.push(idx)
  }
  const out = []
  for (let i = 0; i < vals.length; i += 4) {
    const take = Math.min(4, vals.length - i)
    const n = vals.slice(i, i + take)
    while (n.length < 4) n.push(0)
    out.push((n[0] << 2) | (n[1] >> 4))
    if (take > 2) out.push(((n[1] & 15) << 4) | (n[2] >> 2))
    if (take > 3) out.push(((n[2] & 3) << 6) | n[3])
  }
  return new Uint8Array(out)
}

function cmpUtf16(a, b) {
  const len = Math.min(a.length, b.length)
  for (let i = 0; i < len; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i)
    if (diff !== 0) return diff
  }
  return a.length - b.length
}

const ESC_OUT = { '"': '\\"', '\\': '\\\\', '\b': '\\b', '\t': '\\t', '\n': '\\n' }
ESC_OUT['\f'] = '\\f'
ESC_OUT['\r'] = '\\r'

function escapeString(text) {
  let out = '"'
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    const code = text.charCodeAt(i)
    if (ESC_OUT[ch]) {
      out += ESC_OUT[ch]
    } else if (code < 0x20) {
      out += '\\u' + code.toString(16).padStart(4, '0')
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < text.length ? text.charCodeAt(i + 1) : 0
      if (next < 0xdc00 || next > 0xdfff) fail('INVALID_JSON')
      out += ch + text[i + 1]
      i++
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      fail('INVALID_JSON')
    } else {
      out += ch
    }
  }
  return out + '"'
}

function ser(value) {
  if (value === null) return 'null'
  if (value === true) return 'true'
  if (value === false) return 'false'
  if (typeof value === 'bigint') {
    if (value < I64_MIN || value > U64_MAX) fail('NON_INTEGER_NUMBER')
    return value.toString()
  }
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) fail('NON_INTEGER_NUMBER')
    return ser(BigInt(value))
  }
  if (typeof value === 'string') return escapeString(value)
  if (Array.isArray(value)) return '[' + value.map(ser).join(',') + ']'
  if (value instanceof Map) {
    const keys = [...value.keys()]
    for (const key of keys) {
      if (typeof key !== 'string') fail('INVALID_JSON')
    }
    keys.sort(cmpUtf16)
    const parts = keys.map((k) => escapeString(k) + ':' + ser(value.get(k)))
    return '{' + parts.join(',') + '}'
  }
  fail('INVALID_JSON')
}

export function serialize(value) {
  return ser(value)
}

export function toJCSBytes(value) {
  return utf8Bytes(ser(value))
}

export function commitmentOf(value, saltHex) {
  const salt = hexDecodeLower(saltHex)
  return 'sha256:' + sha256Hex(concatBytes([toJCSBytes(value), salt]))
}

function isDigit(ch) {
  return ch >= '0' && ch <= '9'
}

function scanNumbers(text) {
  let inStr = false
  let esc = false
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (inStr) {
      if (esc) esc = false
      else if (ch === '\\') esc = true
      else if (ch === '"') inStr = false
      continue
    }
    if (ch === '"') {
      inStr = true
      continue
    }
    if (ch === '+') fail('NON_INTEGER_NUMBER')
    if (!isDigit(ch) && !(ch === '-' && isDigit(text[i + 1] || ''))) continue
    let j = ch === '-' ? i + 1 : i
    const start = j
    while (j < text.length && isDigit(text[j])) j++
    const digits = text.slice(start, j)
    if (digits.length > 1 && digits[0] === '0') fail('NON_INTEGER_NUMBER')
    if (j < text.length && 'eE.'.includes(text[j])) fail('NON_INTEGER_NUMBER')
    i = j - 1
  }
}

const ESC_IN = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' }

export function parseStrict(input) {
  let text = input
  if (input instanceof Uint8Array) {
    try {
      text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input)
    } catch {
      fail('INVALID_JSON')
    }
  }
  if (typeof text !== 'string') fail('INVALID_JSON')
  scanNumbers(text)
  let pos = 0
  const len = text.length

  function bad() {
    fail('INVALID_JSON')
  }

  function skipWs() {
    while (pos < len && ' \t\n\r'.includes(text[pos])) pos++
  }

  function hex4() {
    const part = text.slice(pos, pos + 4)
    if (!/^[0-9a-fA-F]{4}$/.test(part)) bad()
    pos += 4
    return parseInt(part, 16)
  }

  function parseString() {
    pos++
    let out = ''
    while (true) {
      if (pos >= len) bad()
      const ch = text[pos]
      const code = text.charCodeAt(pos)
      if (ch === '"') {
        pos++
        return out
      }
      if (ch === '\\') {
        pos++
        if (pos >= len) bad()
        const esc = text[pos++]
        if (esc === 'u') {
          const unit = hex4()
          if (unit >= 0xd800 && unit <= 0xdbff) {
            if (text[pos] !== '\\' || text[pos + 1] !== 'u') bad()
            pos += 2
            const low = hex4()
            if (low < 0xdc00 || low > 0xdfff) bad()
            out += String.fromCharCode(unit, low)
          } else if (unit >= 0xdc00 && unit <= 0xdfff) {
            bad()
          } else {
            out += String.fromCharCode(unit)
          }
        } else if (esc in ESC_IN) {
          out += ESC_IN[esc]
        } else {
          bad()
        }
        continue
      }
      if (code < 0x20) bad()
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = pos + 1 < len ? text.charCodeAt(pos + 1) : 0
        if (next < 0xdc00 || next > 0xdfff) bad()
        out += ch + text[pos + 1]
        pos += 2
        continue
      }
      if (code >= 0xdc00 && code <= 0xdfff) bad()
      out += ch
      pos++
    }
  }

  function parseNumber() {
    const start = pos
    if (text[pos] === '-') pos++
    if (pos >= len || !isDigit(text[pos])) bad()
    if (text[pos] === '0') {
      pos++
      if (pos < len && isDigit(text[pos])) fail('NON_INTEGER_NUMBER')
    } else {
      while (pos < len && isDigit(text[pos])) pos++
    }
    if (pos < len && 'eE.'.includes(text[pos])) fail('NON_INTEGER_NUMBER')
    const raw = text.slice(start, pos)
    if (raw.replace('-', '').length > 20) fail('NON_INTEGER_NUMBER')
    const value = BigInt(raw)
    if (value < I64_MIN || value > U64_MAX) fail('NON_INTEGER_NUMBER')
    return value
  }

  function parseLiteral(word, value) {
    if (text.slice(pos, pos + word.length) !== word) bad()
    pos += word.length
    return value
  }

  function parseArray(depth) {
    pos++
    const arr = []
    skipWs()
    if (text[pos] === ']') {
      pos++
      return arr
    }
    while (true) {
      arr.push(parseValue(depth + 1))
      skipWs()
      if (text[pos] === ',') {
        pos++
        continue
      }
      if (text[pos] === ']') {
        pos++
        return arr
      }
      bad()
    }
  }

  function parseObject(depth) {
    pos++
    const map = new Map()
    skipWs()
    if (text[pos] === '}') {
      pos++
      return map
    }
    while (true) {
      skipWs()
      if (text[pos] !== '"') bad()
      const key = parseString()
      if (map.has(key)) bad()
      skipWs()
      if (text[pos] !== ':') bad()
      pos++
      map.set(key, parseValue(depth + 1))
      skipWs()
      if (text[pos] === ',') {
        pos++
        continue
      }
      if (text[pos] === '}') {
        pos++
        return map
      }
      bad()
    }
  }

  function parseValue(depth) {
    if (depth > 64) bad()
    skipWs()
    if (pos >= len) bad()
    const ch = text[pos]
    if (ch === '{') return parseObject(depth)
    if (ch === '[') return parseArray(depth)
    if (ch === '"') return parseString()
    if (ch === 't') return parseLiteral('true', true)
    if (ch === 'f') return parseLiteral('false', false)
    if (ch === 'n') return parseLiteral('null', null)
    if (ch === '-' || isDigit(ch)) return parseNumber()
    if (ch === '+') fail('NON_INTEGER_NUMBER')
    bad()
  }

  const value = parseValue(0)
  skipWs()
  if (pos !== len) bad()
  return value
}
