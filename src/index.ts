#!/usr/bin/env node
import process from 'node:process'
import { cli } from 'clerc'
import pkg from '../package.json' with { type: 'json' }
import { convertCommand } from './cli/command.ts'

export async function main(argv: string[]): Promise<number> {
  const { exitCode } = await cli({
    name: 'clash2sing-box',
    version: pkg.version,
    description: 'Clash to sing-box configuration converter',
    commands: [convertCommand],
  }).run(argv)
  return exitCode
}

if (import.meta.main) {
  process.exitCode = await main(process.argv.slice(2))
}
