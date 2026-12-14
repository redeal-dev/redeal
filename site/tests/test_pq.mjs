import { readFileSync } from 'node:fs'
import { ml_dsa65 } from '../vendor/post-quantum/ml-dsa.js'
import { parseStrict, get, hexDecodeLower } from '../jcs-bigint.js'

let pass = 0
let fail = 0

function check(name, cond) {
  if (cond) pass++
  else {
    fail++
    console.log('FAIL ' + name)
  }
}

const text = readFileSync(new URL('../../vectors/mldsa65-kat.json', import.meta.url), 'utf8')
const doc = parseStrict(text)
const sig = hexDecodeLower(get(doc, 'signature_hex'))
const msg = hexDecodeLower(get(doc, 'msg_hex'))
const pk = hexDecodeLower(get(doc, 'pubkey_hex'))
check('verify valid', ml_dsa65.verify(sig, msg, pk) === true)
const tampered = new Uint8Array(msg)
tampered[0] = tampered[0] ^ 1
check('verify tampered false', ml_dsa65.verify(sig, tampered, pk) === false)
console.log('test_pq: PASS ' + pass + ' FAIL ' + fail)
if (fail > 0) process.exitCode = 1
