import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { randomBytes } from "crypto";

import { constantTimeEquals } from "./utils";

/**
 * A single API token and the access it grants.
 *
 * Unlike the legacy single `apiKey`, a token is scoped: it names exactly which vaults
 * it may reach and whether it may write. The same token (identified by its secret) is
 * honoured by every vault whose name appears in {@link ApiToken.vaults}, which is how a
 * single credential can span several vaults while a different one is confined to one.
 */
export interface ApiToken {
  /** Stable identifier, used by the settings UI to address a row. Not a secret. */
  id: string;
  /** Human label shown in settings so a token can be recognised at a glance. */
  label: string;
  /** The bearer secret presented as `Authorization: Bearer <token>`. */
  token: string;
  /**
   * Names (as reported by `app.vault.getName()`) of the vaults this token may reach.
   * An empty list means every vault -- the broad grant the legacy key always had.
   */
  vaults: string[];
  /** When false the token may only read (GET/HEAD/OPTIONS); writes are refused. */
  canWrite: boolean;
}

/**
 * The shared, cross-vault token registry.
 *
 * It lives in a single file outside any vault (see {@link tokenRegistryPath}) so that
 * one token definition is seen by every vault's server at once -- assigning vaults to a
 * token, rather than re-entering the token in each vault. `knownVaults` is the set of
 * vault names that have announced themselves (each vault registers its own name on
 * load), so the settings UI can offer them as checkboxes even from a different vault.
 */
export interface TokenRegistry {
  tokens: ApiToken[];
  knownVaults: string[];
}

/** The outcome of checking a presented credential against the registry for one request. */
export type CredentialOutcome =
  | "authorized"
  | "unrecognized"
  | "vault-denied"
  | "write-denied";

export interface CredentialContext {
  /** The full `Authorization` header value as sent, e.g. `"Bearer abc"`, or undefined. */
  presented: string | undefined;
  /** The tokens currently in effect (a snapshot of the registry). */
  tokens: ApiToken[];
  /** The legacy single key, still honoured as an all-vaults read/write grant. */
  legacyApiKey?: string;
  /** This server's own vault name, matched against each token's `vaults`. */
  vaultName: string;
  /** Whether the request mutates the vault (anything other than GET/HEAD/OPTIONS). */
  isWrite: boolean;
}

/** The legacy key, expressed as an implicit token with the broad grant it always had. */
function legacyToken(secret: string): ApiToken {
  return { id: "__legacy__", label: "Legacy API key", token: secret, vaults: [], canWrite: true };
}

function candidateTokens(ctx: CredentialContext): ApiToken[] {
  const all = [...ctx.tokens];
  if (ctx.legacyApiKey) all.push(legacyToken(ctx.legacyApiKey));
  return all;
}

/**
 * Whether the presented secret matches some known token at all, ignoring vault and
 * write scope.
 *
 * This is deliberately separate from {@link evaluateCredential}: the failed-auth
 * throttle counts only genuine guesses, so a real token used against a vault it may not
 * reach must not be treated as a brute-force attempt. Every candidate is compared in
 * constant time and the results OR-ed without an early return, so response timing does
 * not reveal which token (if any) matched.
 */
export function credentialRecognized(ctx: CredentialContext): boolean {
  if (ctx.presented === undefined) return false;
  let matched = false;
  for (const token of candidateTokens(ctx)) {
    if (constantTimeEquals(ctx.presented, `Bearer ${token.token}`)) matched = true;
  }
  return matched;
}

/**
 * Decide whether a request's credential is authorized for this vault and operation.
 *
 * Returns `"unrecognized"` when nothing matches the presented secret, `"vault-denied"`
 * when a valid token is not scoped to this vault, `"write-denied"` when a read-only
 * token is used for a write, and `"authorized"` otherwise. Matching runs over every
 * candidate in constant time before scope is considered.
 */
export function evaluateCredential(ctx: CredentialContext): CredentialOutcome {
  if (ctx.presented === undefined) return "unrecognized";
  let match: ApiToken | null = null;
  for (const token of candidateTokens(ctx)) {
    if (constantTimeEquals(ctx.presented, `Bearer ${token.token}`)) match = token;
  }
  if (match === null) return "unrecognized";
  const vaultAllowed = match.vaults.length === 0 || match.vaults.includes(ctx.vaultName);
  if (!vaultAllowed) return "vault-denied";
  if (ctx.isWrite && !match.canWrite) return "write-denied";
  return "authorized";
}

// ---------------------------------------------------------------------------
// Shared registry persistence
// ---------------------------------------------------------------------------

/** Env var that overrides the registry location (used by tests). */
export const TOKEN_REGISTRY_PATH_ENV = "OBSIDIAN_REST_TOKENS_PATH";

/**
 * The on-disk location of the shared registry: a single file outside any vault so all
 * vaults' servers read the same definitions. Overridable via
 * {@link TOKEN_REGISTRY_PATH_ENV} for tests.
 */
export function tokenRegistryPath(): string {
  const override = process.env[TOKEN_REGISTRY_PATH_ENV];
  if (override) return override;
  return path.join(os.homedir(), ".config", "obsidian-local-rest-api", "tokens.json");
}

const EMPTY_REGISTRY: TokenRegistry = { tokens: [], knownVaults: [] };

function sanitize(raw: unknown): TokenRegistry {
  if (typeof raw !== "object" || raw === null) return { tokens: [], knownVaults: [] };
  const obj = raw as Record<string, unknown>;
  const tokens: ApiToken[] = Array.isArray(obj.tokens)
    ? obj.tokens
        .filter((t): t is Record<string, unknown> => typeof t === "object" && t !== null)
        .map((t) => ({
          id: typeof t.id === "string" ? t.id : generateId(),
          label: typeof t.label === "string" ? t.label : "",
          token: typeof t.token === "string" ? t.token : "",
          vaults: Array.isArray(t.vaults) ? t.vaults.filter((v): v is string => typeof v === "string") : [],
          canWrite: t.canWrite !== false,
        }))
        .filter((t) => t.token.length > 0)
    : [];
  const knownVaults = Array.isArray(obj.knownVaults)
    ? obj.knownVaults.filter((v): v is string => typeof v === "string")
    : [];
  return { tokens, knownVaults };
}

/**
 * Read the registry, returning an empty one when the file is missing or unreadable.
 * Synchronous: callers use it on load and from the settings UI, never per request.
 */
export function readTokenRegistry(): TokenRegistry {
  try {
    const text = fs.readFileSync(tokenRegistryPath(), "utf8");
    return sanitize(JSON.parse(text));
  } catch {
    return { ...EMPTY_REGISTRY, tokens: [], knownVaults: [] };
  }
}

/**
 * Write the registry atomically (temp file + rename) so a concurrent reader -- another
 * vault's server -- never sees a half-written file.
 */
export function writeTokenRegistry(registry: TokenRegistry): void {
  const target = tokenRegistryPath();
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const tmp = `${target}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(registry, null, 2), { encoding: "utf8", mode: 0o600 });
  fs.renameSync(tmp, target);
}

/**
 * Announce this vault's name into the shared registry so other vaults' settings UIs can
 * offer it as a checkbox. Returns the (possibly updated) registry.
 */
export function ensureVaultRegistered(vaultName: string): TokenRegistry {
  const registry = readTokenRegistry();
  if (!registry.knownVaults.includes(vaultName)) {
    registry.knownVaults.push(vaultName);
    try {
      writeTokenRegistry(registry);
    } catch {
      // Registration is best-effort: a read-only disk should not stop the server.
    }
  }
  return registry;
}

/** A random, non-secret identifier for a token row. */
export function generateId(): string {
  return randomBytes(6).toString("hex");
}

/** A fresh bearer secret, matching the entropy of the legacy key (32 random bytes). */
export function generateTokenSecret(): string {
  return randomBytes(32).toString("hex");
}

/** Build a new token with a broad default grant (all vaults, writable). */
export function newToken(label = ""): ApiToken {
  return { id: generateId(), label, token: generateTokenSecret(), vaults: [], canWrite: true };
}
