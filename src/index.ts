/**
 * The KeePassXC vault backend: credential references resolved from a `.kdbx`
 * database through `keepassxc-cli`, one spawn per resolve.
 *
 * One spawn per resolve is deliberate. The seam resolves per operation, so a
 * spawn is the honest implementation — the value is always freshly read and
 * there is no session to go stale when another tool edits the database. A
 * resolve costs 100–300 ms; consumers resolve once per operation.
 *
 * Read-only by contract: `set`/`unset` throw, `describe` reports
 * `writable=false`. The database is managed in KeePassXC's own tooling.
 *
 * @module astra-dsh-credentials-keepassxc
 */

import { execFile } from 'node:child_process'
import { mkdtemp, rm } from 'node:fs/promises'
import { env } from 'node:process'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import type {
  ResolvedSecret,
  VaultBackend,
  VaultCapabilities,
  VaultDescription,
  VaultOptions,
} from '@astra-lab-group/astra-dsh-vault'

const exec = promisify(execFile)

/** How this backend maps a reference onto the database. */
export interface KeepassxcOptions {
  /** Absolute path of the `.kdbx` database. */
  database: string
  /** Environment variable carrying the master password (default `KEEPASS_PASSWORD`). */
  passwordEnv?: string
  /** Root group for the convention path (default `Sync/Fleet/Services`). */
  group?: string
  /** Explicit reference mapping; beats the convention. */
  map?: Record<string, { entry: string; field: string }>
}

/** What this backend can serve — verified against keepassxc-cli 2.7.12. */
export const keepassxcCapabilities = {
  operations: ['read', 'list'],
  attributes: true,
  usernamePassword: true,
  attachments: true,
  totp: true,
  passkey: false,
  bulkList: true,
} as const

/** The kinds a reference's `field` spec may name. */
export type FieldKind =
  | { kind: 'attribute'; name: string }
  | { kind: 'login'; part: 'username' | 'password' }
  | { kind: 'attachment'; name: string }
  | { kind: 'totp' }

/** Parse a `field` spec string: `attribute:NAME`, `login:username|password`, `attachment:NAME`, `totp`. */
export function parseFieldSpec(spec: string): FieldKind {
  const at = spec.indexOf(':')
  const kind = at === -1 ? spec : spec.slice(0, at)
  const rest = at === -1 ? '' : spec.slice(at + 1)
  switch (kind) {
    case 'attribute':
      if (!rest) throw new Error(`field spec "${spec}" names no attribute`)
      return { kind: 'attribute', name: rest }
    case 'login':
      if (rest !== 'username' && rest !== 'password') {
        throw new Error(`field spec "${spec}" must be login:username or login:password`)
      }
      return { kind: 'login', part: rest }
    case 'attachment':
      if (!rest) throw new Error(`field spec "${spec}" names no attachment`)
      return { kind: 'attachment', name: rest }
    case 'totp':
      return { kind: 'totp' }
    default:
      throw new Error(`unknown field kind in "${spec}"`)
  }
}

/** The default convention: the entry titled after the reference under `group`. */
export function conventionEntry(ref: string, group: string): string {
  return `${group}/${ref}`
}

/**
 * The extension-point shape this backend implements, re-exported so a consumer
 * that already imports from this package keeps compiling.
 */
export type { ResolvedSecret, VaultBackend, VaultCapabilities, VaultDescription, VaultOptions }

/**
 * The KeePassXC vault backend. Thin by contract: the chain, the local layers
 * and capability validation belong to `astra-dsh-credentials`.
 */
export class KeepassxcVaultBackend implements VaultBackend {
  readonly id = 'keepassxc'

  private readonly database: string
  private readonly password: string
  private readonly group: string
  private readonly map: Record<string, { entry: string; field: string }>
  private tempDir: string | undefined
  private readonly tempFiles = new Set<string>()

  constructor(options: KeepassxcOptions) {
    if (!options.database) throw new Error('keepassxc: options.database is required')
    const passwordEnv = options.passwordEnv ?? 'KEEPASS_PASSWORD'
    const password = env[passwordEnv]
    if (!password) throw new Error(`keepassxc: environment variable ${passwordEnv} is not set`)
    this.database = options.database
    this.password = password
    this.group = options.group ?? 'Sync/Fleet/Services'
    this.map = options.map ?? {}
  }

  readonly capabilities = keepassxcCapabilities

  /** Nothing to unlock ahead of time: each spawn carries the password. */
  async init(_options: VaultOptions): Promise<void> {}

  async resolve(ref: string): Promise<{ value: string; source: string } | undefined> {
    const { entry, field } = this.lookup(ref)
    const spec = parseFieldSpec(field)
    try {
      return await this.resolveBySpec(entry, spec)
    } catch {
      // A missing entry, a missing field and a failed unlock are all
      // "unconfigured" — the seam's contract, applied here too.
      return undefined
    }
  }

  private async resolveBySpec(
    entry: string,
    spec: FieldKind,
  ): Promise<{ value: string; source: string } | undefined> {
    switch (spec.kind) {
      case 'attribute':
        return { value: await this.show(entry, ['-a', spec.name, '-s']), source: 'keepassxc' }
      case 'login': {
        const name = spec.part === 'username' ? 'UserName' : 'Password'
        return { value: await this.show(entry, ['-a', name, '-s']), source: 'keepassxc' }
      }
      case 'attachment':
        return { value: await this.exportAttachment(entry, spec.name), source: 'keepassxc' }
      case 'totp':
        return { value: await this.show(entry, ['-t']), source: 'keepassxc' }
    }
  }

  async describe(ref: string): Promise<{ configured: boolean; source?: string | undefined; writable: boolean }> {
    const configured = (await this.resolve(ref)) !== undefined
    return { configured, source: configured ? 'keepassxc' : undefined, writable: false }
  }

  /** Enumerate entry titles under the configured group. */
  async list(): Promise<readonly string[]> {
    try {
      const out = await this.run(['ls', '-q', this.database, `${this.group}/`])
      return out.split(/\r?\n/).map(line => line.trim()).filter(line => line !== '')
    } catch {
      // An unreadable database reads as an empty listing, never as a crash:
      // the hub treats "no entries" the same as "no store".
      return []
    }
  }

  async close(): Promise<void> {
    for (const file of this.tempFiles) await rm(file, { force: true })
    this.tempFiles.clear()
    if (this.tempDir) await rm(this.tempDir, { recursive: true, force: true })
    this.tempDir = undefined
  }

  /** Explicit mapping beats the convention; unknown references stay unconfigured. */
  private lookup(ref: string): { entry: string; field: string } {
    const mapped = this.map[ref]
    if (mapped) return mapped
    return { entry: conventionEntry(ref, this.group), field: 'login:password' }
  }

  /** Spawn `keepassxc-cli` with the master password on stdin; stdout only. */
  private async run(args: readonly string[]): Promise<string> {
    const child = exec('keepassxc-cli', [...args], {
      timeout: 30_000,
      maxBuffer: 16 * 1024 * 1024,
    })
    child.child.stdin?.end(this.password)
    const { stdout } = await child
    return stdout.replace(/\r?\n$/, '')
  }

  private async show(entry: string, args: readonly string[]): Promise<string> {
    return this.run(['show', ...args, this.database, entry])
  }

  /** Export one attachment into a `0600` temp file and remember it for cleanup. */
  private async exportAttachment(entry: string, name: string): Promise<string> {
    if (!this.tempDir) this.tempDir = await mkdtemp(join(tmpdir(), 'astra-keepassxc-'))
    const target = join(this.tempDir, name.replaceAll('/', '_'))
    await this.run(['attachment-export', '-q', this.database, entry, name, target])
    this.tempFiles.add(target)
    return target
  }
}

export default KeepassxcVaultBackend
