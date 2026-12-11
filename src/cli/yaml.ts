import * as yaml from 'yaml'
import { z } from 'zod'
import { clashProxySchema } from '../schemas/clash/config.ts'

type VisitedSchemas = Map<yaml.Node, Set<z.core.$ZodType>>

function resolveWithSourceFallback(tag: yaml.ScalarTag, shouldKeepSource: (value: number) => boolean): yaml.ScalarTag {
  return {
    ...tag,
    resolve(value, onError, options) {
      const resolved = tag.resolve(value, onError, options)
      return typeof resolved === 'number' && shouldKeepSource(resolved) ? value : resolved
    },
  }
}

/** Match Go yaml.v3 where overflowing exponents and unsafe integers stay strings instead of losing data */
function yamlTags(tags: yaml.Tags): yaml.Tags {
  return tags.map(entry => {
    if (typeof entry === 'string' || entry.collection !== undefined) {
      return entry
    }
    if (entry.tag === 'tag:yaml.org,2002:float' && entry.format === 'EXP') {
      return resolveWithSourceFallback(entry, value => !Number.isFinite(value))
    }
    if (entry.tag === 'tag:yaml.org,2002:int') {
      return resolveWithSourceFallback(entry, value => !Number.isSafeInteger(value))
    }
    return entry
  })
}

function resolveNode(doc: yaml.Document, node: unknown): unknown {
  return yaml.isAlias(node) ? node.resolve(doc) : node
}

function unwrapSchema(schema: z.core.$ZodType): z.core.$ZodType {
  let current = schema
  while (current instanceof z.ZodOptional || current instanceof z.ZodCatch) {
    current = current.unwrap()
  }
  return current
}

function acceptsString(schema: z.core.$ZodType): boolean {
  const inner = unwrapSchema(schema)
  if (inner instanceof z.ZodString) {
    return true
  }
  if (inner instanceof z.ZodUnion) {
    return inner.options.some(acceptsString)
  }
  return false
}

function isPlainNonStringScalar(node: unknown): node is yaml.Scalar & { source: string } {
  return (
    yaml.isScalar(node) &&
    node.type === yaml.Scalar.PLAIN &&
    node.tag === undefined &&
    node.value !== null &&
    typeof node.value !== 'string' &&
    node.source !== undefined
  )
}

function arrayElementSchema(schema: z.core.$ZodType): z.core.$ZodType | undefined {
  if (schema instanceof z.ZodArray) {
    return schema.element
  }
  if (schema instanceof z.ZodUnion) {
    return schema.options.map(unwrapSchema).find((option): option is z.ZodArray => option instanceof z.ZodArray)
      ?.element
  }
  return undefined
}

function markNewVisit(visited: VisitedSchemas, target: yaml.Node, schema: z.core.$ZodType): boolean {
  let seenSchemas = visited.get(target)
  if (seenSchemas?.has(schema)) {
    return false
  }
  if (seenSchemas === undefined) {
    seenSchemas = new Set()
    visited.set(target, seenSchemas)
  }
  seenSchemas.add(schema)
  return true
}

function preserveObjectMap(doc: yaml.Document, map: yaml.YAMLMap, schema: z.ZodObject, visited: VisitedSchemas): void {
  const shape = schema.shape as Record<string, z.core.$ZodType | undefined>
  for (const pair of map.items) {
    const keyNode = resolveNode(doc, pair.key)
    if (!yaml.isScalar(keyNode) || typeof keyNode.value !== 'string') {
      continue
    }
    const fieldSchema = shape[keyNode.value]
    if (fieldSchema === undefined) {
      continue
    }
    const replacement = preserveStringScalars(doc, pair.value, fieldSchema, visited)
    if (replacement !== undefined) {
      pair.value = replacement
    }
  }
}

function preserveRecordMap(doc: yaml.Document, map: yaml.YAMLMap, schema: z.ZodRecord, visited: VisitedSchemas): void {
  for (const pair of map.items) {
    const keyReplacement = preserveStringScalars(doc, pair.key, schema.keyType, visited)
    if (keyReplacement !== undefined) {
      pair.key = keyReplacement
    }
    const valueReplacement = preserveStringScalars(doc, pair.value, schema.valueType, visited)
    if (valueReplacement !== undefined) {
      pair.value = valueReplacement
    }
  }
}

function preserveSeq(doc: yaml.Document, seq: yaml.YAMLSeq, schema: z.core.$ZodType, visited: VisitedSchemas): void {
  const elementSchema = arrayElementSchema(schema)
  if (elementSchema === undefined) {
    return
  }
  for (const [index, item] of seq.items.entries()) {
    const replacement = preserveStringScalars(doc, item, elementSchema, visited)
    if (replacement !== undefined) {
      seq.items[index] = replacement
    }
  }
}

function preserveStringScalars(
  doc: yaml.Document,
  node: unknown,
  schema: z.core.$ZodType,
  visited: VisitedSchemas,
): yaml.Scalar | undefined {
  const inner = unwrapSchema(schema)
  const target = resolveNode(doc, node)
  if (!yaml.isNode(target)) {
    return undefined
  }

  if (yaml.isScalar(target)) {
    if (!acceptsString(inner) || !isPlainNonStringScalar(target)) {
      return undefined
    }
    // Replace only the alias node so an anchored scalar shared with a numeric field keeps its typed value
    if (yaml.isAlias(node)) {
      return new yaml.Scalar(target.source)
    }
    target.value = target.source
    return undefined
  }

  if (!markNewVisit(visited, target, inner)) {
    return undefined
  }

  if (yaml.isMap(target)) {
    if (inner instanceof z.ZodObject) {
      preserveObjectMap(doc, target, inner, visited)
    } else if (inner instanceof z.ZodRecord) {
      preserveRecordMap(doc, target, inner, visited)
    }
  } else if (yaml.isSeq(target)) {
    preserveSeq(doc, target, inner, visited)
  }

  return undefined
}

function findProxiesSeq(doc: yaml.Document): yaml.YAMLSeq | undefined {
  const root = resolveNode(doc, doc.contents)
  if (!yaml.isMap(root)) {
    return undefined
  }
  const proxiesNode: unknown = root.get('proxies', true)
  const proxiesSeq = resolveNode(doc, proxiesNode)
  return yaml.isSeq(proxiesSeq) ? proxiesSeq : undefined
}

export function parseYaml(content: string): unknown {
  const doc = yaml.parseDocument(content, { customTags: yamlTags })
  // parseDocument collects syntax errors instead of throwing
  if (doc.errors[0] !== undefined) {
    throw doc.errors[0]
  }

  const proxiesSeq = findProxiesSeq(doc)
  if (proxiesSeq !== undefined) {
    const visited: VisitedSchemas = new Map()
    for (const item of proxiesSeq.items) {
      const proxyMap = resolveNode(doc, item)
      if (yaml.isMap(proxyMap)) {
        const typeNode: unknown = proxyMap.get('type', true)
        const resolvedType = resolveNode(doc, typeNode)
        const typeName = yaml.isScalar(resolvedType) ? resolvedType.value : undefined
        preserveStringScalars(doc, proxyMap, clashProxySchema(typeName), visited)
      }
    }
  }

  const parsed: unknown = doc.toJS()
  return parsed
}
