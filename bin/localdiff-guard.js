#!/usr/bin/env node
import { fileURLToPath } from 'node:url';

const entry = new URL('../dist/cli.js', import.meta.url);

try {
  await import(entry.href);
} catch (error) {
  if (error && error.code === 'ERR_MODULE_NOT_FOUND') {
    console.error(
      `localdiff-guard: build output missing (${fileURLToPath(entry)}).\n` +
        'Run "npm run build" or install the published package.'
    );
    process.exit(2);
  }
  throw error;
}
