const VALID_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/

/** A name, or a pattern with `*`. */
const nameMatcher = (pattern: string): RegExp => new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`)

/** `env` entry shape: a name, or a pattern with `*`. */
export const ENTRY = /^[A-Za-z0-9_*]+$/

/** The names of the variables a command is not given: those that match an entry of `env`. Values are never read. */
export function scrub(env: Readonly<Record<string, string | undefined>>, config: readonly string[] = []): string[] {
  const drop = config.map(nameMatcher)
  return Object.entries(env)
    .filter(([name, value]) => value !== undefined && VALID_NAME.test(name) && drop.some((match) => match.test(name)))
    .map(([name]) => name)
    .sort((a, b) => a.localeCompare(b))
}
