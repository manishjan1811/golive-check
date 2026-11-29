#!/usr/bin/env node
import { main } from '../src/cli.js';

const [major] = process.versions.node.split('.').map(Number);
if (major < 20) {
  process.stderr.write(`GoLive Check needs Node.js 20 or newer. You have ${process.version}. Get it from https://nodejs.org\n`);
  process.exit(2);
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (e) => {
    process.stderr.write(`\nSomething went wrong: ${e?.stack || e}\nPlease report it at https://github.com/manishjan1811/golive-check/issues\n`);
    process.exitCode = 2;
  },
);
