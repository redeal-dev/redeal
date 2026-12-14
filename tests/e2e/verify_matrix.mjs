// 3-way PQC matrix (JS leg): verify a server-signed cert with noble.
import { readFileSync } from "node:fs";
import { ml_dsa65 } from "../../site/vendor/post-quantum/ml-dsa.js";
import {
  parseStrict,
  toJCSBytes,
  hexDecodeLower,
} from "../../site/jcs-bigint.js";

const [certPath, pubkey] = process.argv.slice(2);
const cert = parseStrict(readFileSync(certPath, "utf8"));
const payload = new Map(cert);
payload.delete("signature");
const sig = cert.get("signature");
if (typeof sig !== "string" || !sig.startsWith("mldsa65:")) {
  process.exit(1);
}
const sigHex = sig.slice("mldsa65:".length);
const pkHex = pubkey.startsWith("mldsa65:")
  ? pubkey.slice("mldsa65:".length)
  : pubkey;
const ok = ml_dsa65.verify(
  hexDecodeLower(sigHex),
  toJCSBytes(payload),
  hexDecodeLower(pkHex),
);
console.log(ok ? "MATRIX_JS_VERIFY_OK" : "MATRIX_JS_VERIFY_FAIL");
process.exit(ok ? 0 : 1);
