#!/usr/bin/env node
import { main } from "../lib/cli.mjs";
process.exitCode = await main(process.argv.slice(2), {
  platform: process.platform,
  arch: process.arch
}, {
  stdout: process.stdout,
  stderr: process.stderr
});
