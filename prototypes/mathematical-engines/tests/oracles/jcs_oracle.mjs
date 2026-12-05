// Independent RFC 8785 oracle (TEST-ONLY), executed by Node.js.
//
// Uses the ECMAScript engine's own JSON.parse, JSON.stringify (Number#toString
// per ECMA-262 7.1.12.1, string escaping) and Array#sort (UTF-16 code-unit
// order), i.e. the definitions RFC 8785 section 3.2 is built on. Shares no
// code with the Python rfc8785 package or veritrace_math.jcs.
//
// stdin: {"mode":"canon","items":[jsonText,...]}  -> {"out":[canonicalText|null,...]}
//        {"mode":"num","items":[hex64bits,...]}    -> {"out":[serialization,...]}
import { readFileSync } from 'node:fs';

function canonicalize(value) {
  if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('non-finite');
  if (typeof value === 'string' && !value.isWellFormed()) throw new Error('lone surrogate');
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  const keys = Object.keys(value).sort();
  for (const k of keys) if (!k.isWellFormed()) throw new Error('lone surrogate key');
  return '{' + keys.map(k => JSON.stringify(k) + ':' + canonicalize(value[k])).join(',') + '}';
}

const req = JSON.parse(readFileSync(0, 'utf8'));
let out;
if (req.mode === 'canon') {
  out = req.items.map(t => { try { return canonicalize(JSON.parse(t)); } catch { return null; } });
} else if (req.mode === 'num') {
  out = req.items.map(h => canonicalize(Buffer.from(h, 'hex').readDoubleBE(0)));
} else {
  throw new Error('unknown mode');
}
process.stdout.write(JSON.stringify({ node: process.version, out }));
