import { z } from 'zod'

/**
 * Split `left=right` entries on the *first* `=`, which leaves the right-hand side free to
 * contain one, as in a regex lookahead, a filesystem path or base64 padding. A pattern on the left writes a literal `=` as `\x3d`
 */
export const GroupSpec = z.string().transform((entry, ctx) => {
  const separator = entry.indexOf('=')
  const pattern = entry.slice(separator + 1)
  if (separator <= 0 || pattern === '') {
    ctx.addIssue({ code: 'custom', message: 'must look like "tag=regex"' })
    return z.NEVER
  }
  // Deliberately flagless. `RegExp.prototype.test` advances `lastIndex` on a `/g/` regex, so a
  // shared instance would match every other candidate.
  try {
    return { tag: entry.slice(0, separator), match: new RegExp(pattern) }
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error)
    ctx.addIssue({ code: 'custom', message: `invalid regex: ${reason}` })
    return z.NEVER
  }
})
