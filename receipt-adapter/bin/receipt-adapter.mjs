#!/usr/bin/env node
// CLI for receipt-adapter.
import { ingestReceiptLog } from '../src/adapter.mjs';

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      const v = argv[++i];
      if (v === undefined) throw Object.assign(new Error(`Missing value for ${a}`), { code: 'USAGE' });
      out[k] = v;
    } else {
      out._.push(a);
    }
  }
  return out;
}

try {
  const cmd = process.argv[2];
  if (cmd !== 'ingest') {
    throw Object.assign(new Error('usage: receipt-adapter.mjs ingest --log <file> --alexandria <dir> [--realm <name>] [--state <file>]'), { code: 'USAGE' });
  }
  const args = parseArgs(process.argv.slice(3));
  const result = await ingestReceiptLog({
    logPath: args.log,
    alexandriaDir: args.alexandria,
    realm: args.realm || 'default',
    statePath: args.state || null,
  });
  console.log(JSON.stringify(result));
} catch (e) {
  console.error(JSON.stringify({ ok: false, error: e.code || 'FAILED', message: e.message }));
  process.exitCode = e.code === 'USAGE' ? 2 : 1;
}
