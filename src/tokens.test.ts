import * as fs from "fs";
import * as os from "os";
import * as path from "path";

import {
  ApiToken,
  TOKEN_REGISTRY_PATH_ENV,
  credentialRecognized,
  ensureVaultRegistered,
  evaluateCredential,
  newToken,
  readTokenRegistry,
  tokenRegistryPath,
  writeTokenRegistry,
} from "./tokens";

const token = (over: Partial<ApiToken> = {}): ApiToken => ({
  id: "t1",
  label: "test",
  token: "secret",
  vaults: [],
  canWrite: true,
  ...over,
});

describe("evaluateCredential", () => {
  test("no header is unrecognized", () => {
    expect(
      evaluateCredential({ presented: undefined, tokens: [token()], vaultName: "A", isWrite: false }),
    ).toBe("unrecognized");
  });

  test("wrong secret is unrecognized", () => {
    expect(
      evaluateCredential({ presented: "Bearer nope", tokens: [token()], vaultName: "A", isWrite: false }),
    ).toBe("unrecognized");
  });

  test("empty vaults list grants every vault", () => {
    expect(
      evaluateCredential({ presented: "Bearer secret", tokens: [token({ vaults: [] })], vaultName: "anything", isWrite: false }),
    ).toBe("authorized");
  });

  test("token scoped to this vault is authorized", () => {
    expect(
      evaluateCredential({ presented: "Bearer secret", tokens: [token({ vaults: ["A", "B"] })], vaultName: "B", isWrite: false }),
    ).toBe("authorized");
  });

  test("token not scoped to this vault is vault-denied", () => {
    expect(
      evaluateCredential({ presented: "Bearer secret", tokens: [token({ vaults: ["A"] })], vaultName: "B", isWrite: false }),
    ).toBe("vault-denied");
  });

  test("read-only token on a write is write-denied", () => {
    expect(
      evaluateCredential({ presented: "Bearer secret", tokens: [token({ canWrite: false })], vaultName: "A", isWrite: true }),
    ).toBe("write-denied");
  });

  test("read-only token on a read is authorized", () => {
    expect(
      evaluateCredential({ presented: "Bearer secret", tokens: [token({ canWrite: false })], vaultName: "A", isWrite: false }),
    ).toBe("authorized");
  });

  test("vault scope is checked before write scope", () => {
    expect(
      evaluateCredential({ presented: "Bearer secret", tokens: [token({ vaults: ["A"], canWrite: false })], vaultName: "B", isWrite: true }),
    ).toBe("vault-denied");
  });

  test("legacy api key grants all vaults read and write", () => {
    expect(
      evaluateCredential({ presented: "Bearer legacy", tokens: [], legacyApiKey: "legacy", vaultName: "Z", isWrite: true }),
    ).toBe("authorized");
  });

  test("matches the right token among several", () => {
    const tokens = [token({ id: "a", token: "aaa", vaults: ["X"] }), token({ id: "b", token: "bbb", vaults: ["Y"] })];
    expect(evaluateCredential({ presented: "Bearer bbb", tokens, vaultName: "Y", isWrite: false })).toBe("authorized");
    expect(evaluateCredential({ presented: "Bearer bbb", tokens, vaultName: "X", isWrite: false })).toBe("vault-denied");
  });
});

describe("credentialRecognized", () => {
  test("true for any matching secret regardless of scope", () => {
    expect(
      credentialRecognized({ presented: "Bearer secret", tokens: [token({ vaults: ["other"] })], vaultName: "A", isWrite: true }),
    ).toBe(true);
  });
  test("true for the legacy key", () => {
    expect(
      credentialRecognized({ presented: "Bearer legacy", tokens: [], legacyApiKey: "legacy", vaultName: "A", isWrite: true }),
    ).toBe(true);
  });
  test("false when nothing matches", () => {
    expect(
      credentialRecognized({ presented: "Bearer x", tokens: [token()], vaultName: "A", isWrite: false }),
    ).toBe(false);
  });
});

describe("registry persistence", () => {
  let dir: string;
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "token-registry-"));
    process.env[TOKEN_REGISTRY_PATH_ENV] = path.join(dir, "nested", "tokens.json");
  });
  afterEach(() => {
    delete process.env[TOKEN_REGISTRY_PATH_ENV];
    fs.rmSync(dir, { recursive: true, force: true });
  });

  test("reading a missing file yields an empty registry", () => {
    expect(readTokenRegistry()).toEqual({ tokens: [], knownVaults: [] });
  });

  test("write then read round-trips and creates parent dirs", () => {
    const t = newToken("agent");
    writeTokenRegistry({ tokens: [t], knownVaults: ["A"] });
    expect(fs.existsSync(tokenRegistryPath())).toBe(true);
    expect(readTokenRegistry()).toEqual({ tokens: [t], knownVaults: ["A"] });
  });

  test("corrupt file reads as empty", () => {
    fs.mkdirSync(path.dirname(tokenRegistryPath()), { recursive: true });
    fs.writeFileSync(tokenRegistryPath(), "{not json");
    expect(readTokenRegistry()).toEqual({ tokens: [], knownVaults: [] });
  });

  test("sanitize drops tokens without a secret and defaults canWrite to true", () => {
    fs.mkdirSync(path.dirname(tokenRegistryPath()), { recursive: true });
    fs.writeFileSync(
      tokenRegistryPath(),
      JSON.stringify({ tokens: [{ id: "x", label: "l" }, { id: "y", token: "k" }], knownVaults: ["A", 5] }),
    );
    const reg = readTokenRegistry();
    expect(reg.tokens).toEqual([{ id: "y", label: "", token: "k", vaults: [], canWrite: true }]);
    expect(reg.knownVaults).toEqual(["A"]);
  });

  test("ensureVaultRegistered adds a name once", () => {
    ensureVaultRegistered("A");
    ensureVaultRegistered("A");
    ensureVaultRegistered("B");
    expect(readTokenRegistry().knownVaults).toEqual(["A", "B"]);
  });

  test("newToken produces distinct ids and secrets", () => {
    const a = newToken();
    const b = newToken();
    expect(a.id).not.toEqual(b.id);
    expect(a.token).not.toEqual(b.token);
    expect(a.token.length).toBeGreaterThanOrEqual(64);
  });
});
