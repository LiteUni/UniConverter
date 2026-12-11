import { readFile } from 'node:fs/promises'
import { parseYaml } from './yaml.ts'

/** `URL.parse` handles casing and malformed input that a prefix test would get wrong. */
export function isHttpUrl(input: string): boolean {
  const url = URL.parse(input)
  return url !== null && (url.protocol === 'http:' || url.protocol === 'https:')
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

export async function readInput(source: string): Promise<string> {
  if (!isHttpUrl(source)) {
    return readFile(source, 'utf-8')
  }

  const response = await fetch(source, { headers: { 'User-Agent': 'ClashMeta' } })
  // Without this, an error page's HTML gets parsed as a config and fails confusingly.
  if (!response.ok) {
    throw new Error(`Failed to fetch ${source}: ${response.status.toString()} ${response.statusText}`)
  }
  return response.text()
}

/** JSON is tried first: JSON with tab indentation is valid JSON but invalid YAML. */
export function parseDocument(content: string, source: string): object {
  let parsed: unknown
  try {
    parsed = JSON.parse(content)
  } catch {
    try {
      parsed = parseYaml(content)
    } catch (error) {
      throw new Error(`Could not parse ${source} as JSON or YAML: ${errorMessage(error)}`)
    }
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${source} does not contain a configuration object`)
  }
  return parsed
}
