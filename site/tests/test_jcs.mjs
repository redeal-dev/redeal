import { readFileSync } from 'node:fs'
import {
  parseStrict, serialize, mkObj, get, JcsError, b64urlEncode, b64urlDecode, commitmentOf,
} from '../jcs-bigint.js'

let pass = 0
let fail = 0

function check(name, cond) {
  if (cond) pass++
  else {
    fail++
    console.log('FAIL ' + name)
  }
}

function loadCases(file) {
  const text = readFileSync(new URL('../../vectors/' + file, import.meta.url), 'utf8')
  const doc = parseStrict(text)
  return get(doc, 'cases')
}

function runCases(file) {
  const cases = loadCases(file)
  for (let i = 0; i < cases.length; i++) {
    const item = cases[i]
    const input = get(item, 'input')
    const ok = get(item, 'ok')
    const label = file + '[' + i + '] ' + String(input).slice(0, 60)
    try {
      const value = parseStrict(input)
      if (ok !== true) {
        check(label + ' should fail', false)
        continue
      }
      check(label, serialize(value) === get(item, 'jcs'))
    } catch (err) {
      if (ok !== false) check(label + ' unexpected ' + err.code, false)
      else check(label, err instanceof JcsError && err.code === get(item, 'error'))
    }
  }
}

runCases('jcs-torture.json')
runCases('fuzz500.json')
check('-0 maps to 0n', parseStrict('-0') === 0n)
const proto = parseStrict('{"__proto__":1,"constructor":2}')
check('proto is Map', proto instanceof Map)
check('proto get', get(proto, '__proto__') === 1n)
check('proto no pollution', {}.polluted === undefined && {}.x === undefined)
const sorted = mkObj([['\uFFFD', 1n], ['\uD800\uDC00', 2n]])
check('utf16 sort', serialize(sorted) === '{"\uD800\uDC00":2,"\uFFFD":1}')
check('big int safe', serialize(parseStrict('9007199254740993')) === '9007199254740993')
const raw = new Uint8Array([0, 1, 2, 254, 255])
check('b64url roundtrip', b64urlDecode(b64urlEncode(raw)).toString() === raw.toString())
const cm = commitmentOf(mkObj([['bid', 100n]]), 'aa'.repeat(32))
check('commitmentOf format', /^sha256:[0-9a-f]{64}$/.test(cm))
check('escaped quote scan', serialize(parseStrict('{"a":"\\"1.0+01e2"}')) === '{"a":"\\"1.0+01e2"}')
let bomRejected = false
try { parseStrict(new Uint8Array([0xef, 0xbb, 0xbf, 0x31])) } catch (e) { bomRejected = e instanceof JcsError }
check('utf8 BOM bytes rejected', bomRejected)
console.log('test_jcs: PASS ' + pass + ' FAIL ' + fail)
if (fail > 0) process.exitCode = 1
