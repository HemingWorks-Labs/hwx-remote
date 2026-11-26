// REVIEWED SOURCE-ONLY PRODUCT V2 VERIFIER. Runtime imports are allowed but
// the maintained CLI is held by RELEASE_EXECUTION_QUALIFIED=false and this
// immutable source pin remains null. No fixture trust may reach actual CLI.
import {createHash, createPublicKey, verify} from 'node:crypto';

export const PRODUCT_V2_RELEASE_PIN = Object.freeze({"version":"0.1.0","releaseSequence":1,"manifestSha256":"2f7ed8de502a78f7a9af07124baa211511cb68a96f949e9718c20df3e68a10ea","ownerPublicSpkiSha256":"24f69b1a493072e6ba6cd52981e0dda1c72c5f5499f08d6bc9ceabb07470abea","ownerApprovalSha256":"370ae1bb3e07441ff555fc321726a3250badc341ea501fa35769112834af1c6d","backendReleaseSha256":"446882eb56e2c1726aebd36124069d22c28083ae47cae2fd63f3fb8a8be84976","workerBundleSha256":"37e6108254dafb8d02c809fff150d8a39ab70ee4390392c17937ebb13f7ce901","buildInputsSha256":"711225139f42ecf8b1f04ad9fd41d6fed588e9b22b6400abd979666bab707f70","publicKey":"-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAOzGfyDthmIP1chmcjOhvYgyzIl/hgc4A3pmqBCfm/2o=\n-----END PUBLIC KEY-----\n"});
export const OWNER_V2_PUBLIC_SPKI_SHA256 =
  '24f69b1a493072e6ba6cd52981e0dda1c72c5f5499f08d6bc9ceabb07470abea';
export const DOMAIN = Buffer.from('HWX:PUBLIC:LINUX:X64:PRODUCT:RELEASE:V2\0');
export const SCHEMA = 'HWX_PUBLIC_LINUX_X64_RELEASE_V2';
export const PRODUCT_SCOPE = 'PUBLIC_PRODUCT_DISTRIBUTION';
export const PATH = 'native/linux-x64/hwx-device';
export const MAX_LEASE_SECONDS = 30 * 24 * 60 * 60;
const EXACT_KEYS = Object.freeze([
  'schema','version','scope','target','releaseSequence',
  'issuedAt','expiresAt','ownerPublicSpkiSha256','ownerApprovalSha256',
  'backendReleaseSha256','workerBundleSha256','buildInputsSha256','artifacts'
]);
const PIN_KEYS = Object.freeze([
  'version','releaseSequence','manifestSha256','ownerPublicSpkiSha256',
  'ownerApprovalSha256','backendReleaseSha256','workerBundleSha256',
  'buildInputsSha256','publicKey'
]);
const exact = (v, expected) => v !== null && typeof v === 'object' &&
  !Array.isArray(v) && Object.keys(v).join('|') === expected.join('|');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const isSha = s => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
const isUInt = n => Number.isSafeInteger(n) && n > 0;
const semver = value => typeof value === 'string' &&
  /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(value) &&
  value.split('.').every(p => Number.isSafeInteger(Number(p)) && Number(p) <= 4294967295);
const fail = () => {throw new Error('HWX_PRODUCT_LINUX_V2_SIGNATURE_NOT_ADMITTED');};
const verified = new WeakSet();

// The optional expectedFp override is reserved for directly invoked OFFLINE
// synthetic test fixtures. Production entrypoints NEVER supply this argument;
// therefore they use the hardcoded actual human-approved owner public SPKI.
export function sourceOnlyVerifyProductManifestV2(raw, signature, now, pin,
    expectedFp = OWNER_V2_PUBLIC_SPKI_SHA256) {
  try {
    if (!Buffer.isBuffer(raw) || raw.length === 0 || raw.length > 8192 ||
        !Buffer.isBuffer(signature) || signature.length !== 64 ||
        !isUInt(now) || !exact(pin,PIN_KEYS) ||
        !semver(pin.version) || !isUInt(pin.releaseSequence) ||
        !isSha(pin.manifestSha256) || !isSha(pin.ownerPublicSpkiSha256) ||
        !isSha(expectedFp) || expectedFp !== pin.ownerPublicSpkiSha256 ||
        typeof pin.publicKey !== 'string' || pin.publicKey.length > 512 ||
        ![pin.ownerApprovalSha256,pin.backendReleaseSha256,
          pin.workerBundleSha256,pin.buildInputsSha256].every(isSha) ||
        sha(raw) !== pin.manifestSha256) fail();
    const publicKey = createPublicKey(pin.publicKey);
    const der = publicKey.export({type:'spki',format:'der'});
    if (publicKey.asymmetricKeyType !== 'ed25519' ||
        sha(der) !== expectedFp ||
        !verify(null,Buffer.concat([DOMAIN,raw]),publicKey,signature)) fail();
    const manifest = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
    if (!exact(manifest,EXACT_KEYS) ||
        !exact(manifest.artifacts,['linux-x64']) ||
        !exact(manifest.artifacts['linux-x64'],['path','sha256','size']) ||
        Buffer.from(JSON.stringify(manifest),'utf8').compare(raw) !== 0 ||
        manifest.schema !== SCHEMA ||
        manifest.scope !== PRODUCT_SCOPE ||
        manifest.target !== 'linux-x64' ||
        manifest.version !== pin.version ||
        manifest.releaseSequence !== pin.releaseSequence ||
        !isUInt(manifest.issuedAt) || !isUInt(manifest.expiresAt) ||
        manifest.issuedAt > now || now >= manifest.expiresAt ||
        manifest.expiresAt - manifest.issuedAt > MAX_LEASE_SECONDS ||
        manifest.ownerPublicSpkiSha256 !== expectedFp ||
        manifest.ownerApprovalSha256 !== pin.ownerApprovalSha256 ||
        manifest.backendReleaseSha256 !== pin.backendReleaseSha256 ||
        manifest.workerBundleSha256 !== pin.workerBundleSha256 ||
        manifest.buildInputsSha256 !== pin.buildInputsSha256) fail();
    const entry = manifest.artifacts['linux-x64'];
    if (entry.path !== PATH || !isSha(entry.sha256) ||
        !isUInt(entry.size) || entry.size < 4096 ||
        entry.size > 25 * 1024 * 1024) fail();
    Object.freeze(entry);
    Object.freeze(manifest.artifacts);
    verified.add(manifest);
    return Object.freeze(manifest);
  } catch {
    fail();
  }
}

export function sourceOnlyVerifyProductLinuxV2(raw, signature, artifact, now, pin,
    expectedFp = OWNER_V2_PUBLIC_SPKI_SHA256) {
  const manifest = sourceOnlyVerifyProductManifestV2(raw, signature, now, pin, expectedFp);
  sourceOnlyVerifiedArtifact(manifest,artifact);
  return manifest;
}

// Authentication/structure is completed before the network fetch. The
// resulting entry only originates from the WeakSet-backed signed manifest.
export function sourceOnlyVerifiedProductEntry(manifest) {
  if (!verified.has(manifest) || manifest.artifacts?.['linux-x64']?.path !== PATH)
    fail();
  return manifest.artifacts['linux-x64'];
}

// A forged JSON object, old V1 manifest or malformed unsigned object never
// counts as a signed V2 manifest; approval never comes from a hash alone.
export function sourceOnlyVerifiedArtifact(manifest, bytes) {
  if (!verified.has(manifest) || !Buffer.isBuffer(bytes) ||
      bytes.length !== manifest.artifacts['linux-x64'].size ||
      sha(bytes) !== manifest.artifacts['linux-x64'].sha256) fail();
  return Object.freeze({target:'linux-x64',path:PATH,
    sha256:manifest.artifacts['linux-x64'].sha256,size:bytes.length});
}
