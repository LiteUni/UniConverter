import type { Options } from '../convert/options.ts'
import { writeFile } from 'node:fs/promises'
import process from 'node:process'
import { convert } from '../convert/convert.ts'
import { annotateEntryGeo } from '../geo/annotate.ts'
import { readCountryDb } from '../geo/country-db.ts'
import { merge } from '../object.ts'
import { classifyInputs } from './classify.ts'
import { parseDocument, readInput } from './input.ts'

export async function convertAction(
  inputs: string[],
  output: string | undefined,
  options: Options,
  entryGeoDb?: string,
): Promise<void> {
  const documents = await Promise.all(
    inputs.map(async source => ({ source, value: parseDocument(await readInput(source), source) })),
  )

  const { clash, singbox } = classifyInputs(documents)
  const clashInput = merge(...clash)
  // Runs before `convert` so the groups filter on the finished names. Kept out of `convert`
  // itself, which stays synchronous and free of file and network access.
  const entryWarnings =
    entryGeoDb === undefined ? [] : await annotateEntryGeo(clashInput, { locate: await readCountryDb(entryGeoDb) })
  const { config, warnings } = convert(clashInput, merge(...singbox), options)

  for (const warning of [...entryWarnings, ...warnings]) {
    process.stderr.write(`warning: ${warning}\n`)
  }

  const json = JSON.stringify(config, null, 2)
  if (output === undefined || output === '-' || output === 'stdout') {
    process.stdout.write(`${json}\n`)
  } else {
    await writeFile(output, `${json}\n`)
  }
}
