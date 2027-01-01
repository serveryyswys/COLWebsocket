#!/usr/bin/env node
import { run } from '../src/cli.js';

const r = await run(process.argv.slice(2));
if (typeof r === 'number') process.exit(r);
