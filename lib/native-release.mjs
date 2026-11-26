import { createHash, createPublicKey, verify } from "node:crypto";

// Release engineering must replace these in reviewed source, never via env/CLI.
export const RELEASE_PIN = null;
export const NATIVE_TARGETS = Object.freeze(Object.fromEntries(
  ["linux", "darwin", "win32"].flatMap(os => ["x64", "arm64"].map(arch => {
    const target = `${os}-${arch}`;
    return [target, `native/${target}/hwx-device${os === "win32" ? ".exe" : ""}`];
  }))
));
const verifiedManifests = new WeakSet();
const digest = bytes => createHash("sha256").update(bytes).digest("hex");
const fail = () => { throw new Error("HWX_REMOTE_NATIVE_RELEASE_INVALID"); };
const exactKeys = (value, keys) => value !== null && typeof value === "object"
  && !Array.isArray(value) && Object.keys(value).sort().join(",") === [...keys].sort().join(",");

// Pure verification only: never resolves a URL, reads a caller path or executes code.
// The digest pins the exact signed bytes, including JSON whitespace/key order.
export function verifyReleaseManifest(bytes, signature, pin) {
  if (!Buffer.isBuffer(bytes) || bytes.length > 65536 || !Buffer.isBuffer(signature)
      || signature.length !== 64 || !exactKeys(pin, ["version", "manifestSha256", "publicKey"])
      || typeof pin.version !== "string" || !/^\d+\.\d+\.\d+$/.test(pin.version)
      || typeof pin.manifestSha256 !== "string" || !/^[a-f0-9]{64}$/.test(pin.manifestSha256)
      || digest(bytes) !== pin.manifestSha256) fail();
  try {
    const key = createPublicKey(pin.publicKey);
    if (key.asymmetricKeyType !== "ed25519" || !verify(null, bytes, key, signature)) fail();
    const manifest = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    if (!exactKeys(manifest, ["schema", "version", "artifacts"])
        || manifest.schema !== 1 || manifest.version !== pin.version
        || !exactKeys(manifest.artifacts, Object.keys(NATIVE_TARGETS))) fail();
    for (const [target, path] of Object.entries(NATIVE_TARGETS)) {
      const entry = manifest.artifacts[target];
      if (!exactKeys(entry, ["path", "sha256", "size"]) || entry.path !== path
          || typeof entry.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(entry.sha256)
          || !Number.isSafeInteger(entry.size) || entry.size <= 0) fail();
      Object.freeze(entry);
    }
    Object.freeze(manifest.artifacts);
    verifiedManifests.add(manifest);
    return Object.freeze(manifest);
  } catch {
    fail();
  }
}

export function verifyNativeArtifact(manifest, platform, arch, bytes) {
  const target = `${platform}-${arch}`;
  if (!verifiedManifests.has(manifest) || !Object.hasOwn(NATIVE_TARGETS, target) || !Buffer.isBuffer(bytes)) fail();
  const entry = manifest.artifacts[target];
  if (bytes.length !== entry.size || digest(bytes) !== entry.sha256) fail();
  // This descriptor confers no authority and is never an executable handle.
  return Object.freeze({ target, path: entry.path, sha256: entry.sha256, size: entry.size });
}
