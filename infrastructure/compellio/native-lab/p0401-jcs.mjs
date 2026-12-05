import { readFileSync } from 'node:fs';

// RFC 8785 sections 3.2 and Appendix A. The caller rejects duplicate names
// before this parser runs. Emit names directly to preserve UTF-16 sort order.
function canonicalize(value) {
  if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('Non-finite number');
  if (typeof value === 'string' && !value.isWellFormed()) throw new Error('Unpaired surrogate');
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalize).join(',') + ']';
  const members = Object.keys(value).sort().map(name => canonicalize(name) + ':' + canonicalize(value[name]));
  return '{' + members.join(',') + '}';
}

const appendixB = [
  ['0000000000000000', '0'],
  ['8000000000000000', '0'],
  ['0000000000000001', '5e-324'],
  ['7fefffffffffffff', '1.7976931348623157e+308'],
  ['4340000000000000', '9007199254740992'],
  ['44b52d02c7e14af6', '1e+23'],
  ['3eb0c6f7a0b5ed8d', '0.000001'],
  ['41b3de4355555555', '333333333.3333333'],
  ['43143ff3c1cb0959', '1424953923781206.2'],
];
for (const [bits, expected] of appendixB) {
  if (canonicalize(Buffer.from(bits, 'hex').readDoubleBE()) !== expected) {
    throw new Error('RFC 8785 Appendix B check failed for ' + bits);
  }
}
if (canonicalize(JSON.parse('{"2":2,"10":10}')) !== '{"10":10,"2":2}') {
  throw new Error('Integer-looking member names did not sort lexically');
}
process.stdout.write(JSON.stringify({ appendixB, node: process.version,
  canonical: JSON.parse(readFileSync(0, 'utf8')).map(s => canonicalize(JSON.parse(s))) }));
