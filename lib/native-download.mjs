// Source-only first-party signed native Rust artifact transfer.
// npm distributes the lightweight Node bootstrap; HWX distributes the signed
// native bytes separately over reviewed first-party HTTPS.
// NEVER use a URL, release pin, key or executable from CLI/env/relay/Task.
// The real release origin and key are deliberately NOT provisioned yet.
import {createHash} from 'node:crypto';
import {constants as F, closeSync, fstatSync, lstatSync, mkdtempSync, mkdirSync,
  openSync, readSync, realpathSync, rmSync, writeFileSync, chmodSync} from 'node:fs';
import path from 'node:path';
import {NATIVE_TARGETS, verifyNativeArtifact, verifyReleaseManifest} from './native-release.mjs';
import {launchVerifiedNative, linuxElfMatches, EXIT_UNAVAILABLE} from './native-launch.mjs';
import {sourceOnlyVerifyProductManifestV2,sourceOnlyVerifiedProductEntry,
  sourceOnlyVerifiedArtifact,PATH as PRODUCT_V2_PATH} from './public-linux-v2.mjs';

// Future independently reviewed release must replace null in source only
// AFTER actual DNS/TLS, CDN immutability, release key pin and owner Gate.
export const FIRST_PARTY_NATIVE_ORIGIN = 'https://downloads.hemingworks.app';
const MAX_MANIFEST_BYTES = 65536;
const MAX_NATIVE_BYTES = 128 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 45000;
const err = () => {throw new Error('HWX_REMOTE_FIRSTPARTY_NATIVE_DENIED');};
const ensure = (x) => {if (!x) err();};
const ownerUid = () => typeof process.getuid === 'function' ? process.getuid() : -1;
const same = (a,b) => a.dev === b.dev && a.ino === b.ino && a.size === b.size;
const signedSha = bytes => createHash('sha256').update(bytes).digest('hex');

function readOwnedPackageFile(root,rel,max,exactSize=null) {
  ensure(typeof root === 'string' && path.isAbsolute(root) && root === realpathSync(root));
  ensure(rel === 'release/manifest.json' || rel === 'release/manifest.sig');
  for (const dirname of [root,path.join(root,'release')]) {
    const s = lstatSync(dirname);
    ensure(s.isDirectory() && !s.isSymbolicLink() &&
      (s.uid === ownerUid() || s.uid === 0) && !(s.mode & 0o022));
  }
  const name=path.join(root,rel);
  const st=lstatSync(name);
  ensure(st.isFile() && !st.isSymbolicLink() && st.nlink === 1 &&
    (st.uid === ownerUid() || st.uid === 0) && !(st.mode & 0o022) &&
    st.size > 0 && st.size <= max && (exactSize === null || st.size === exactSize));
  ensure(typeof F.O_NOFOLLOW === 'number' && typeof F.O_NONBLOCK === 'number');
  const fd=openSync(name,F.O_RDONLY | F.O_NOFOLLOW | F.O_NONBLOCK);
  try {
    const before=fstatSync(fd);
    ensure(before.isFile() && before.nlink === 1 && same(st,before));
    const out=Buffer.allocUnsafe(before.size);
    let n=0;
    while(n<out.length){const part=readSync(fd,out,n,out.length-n,n);ensure(part>0);n+=part;}
    ensure(same(before,fstatSync(fd)) && same(st,lstatSync(name)));
    return out;
  } finally {closeSync(fd);}
}

// A reviewed constant in the *published npm source*, never a runtime
// override. The host need not yet resolve while this release is held.
export function signedFirstPartyArtifactUrl(releaseOrigin,version,platform,arch) {
  ensure(typeof releaseOrigin === 'string' &&
    /^https:\/\/[a-z0-9.-]+$/.test(releaseOrigin) &&
    /^\d+\.\d+\.\d+$/.test(version));
  const base=new URL(releaseOrigin);
  ensure(base.origin === releaseOrigin && base.protocol === 'https:' &&
    base.username === '' && base.password === '' && base.port === '' &&
    base.pathname === '/' && base.search === '' && base.hash === '' &&
    base.hostname.endsWith('.hemingworks.app') &&
    base.hostname.split('.').length >= 3);
  const target=`${platform}-${arch}`;
  ensure(Object.hasOwn(NATIVE_TARGETS,target));
  const rel=NATIVE_TARGETS[target];
  ensure(/^native\/(?:linux|darwin|win32)-(?:x64|arm64)\/hwx-device(?:\.exe)?$/.test(rel));
  return `${releaseOrigin}/hwx-remote/releases/${version}/${rel}`;
}

// Accept a manifest ONLY after verifying the exact manifest bytes and Ed25519
// signature via the existing native-release verifier. The fetchImpl parameter
// is only used by offline test fixtures; the executable CLI passes global fetch
// and a source-pinned, independently released origin, not user input.
export async function downloadVerifiedFirstPartyArtifact({manifest,platform,arch,releaseOrigin,
  fetchImpl=globalThis.fetch}) {
  ensure(manifest && typeof manifest === 'object' && typeof fetchImpl === 'function');
  const target=`${platform}-${arch}`;
  ensure(Object.hasOwn(NATIVE_TARGETS,target) &&
    manifest.artifacts && manifest.artifacts[target]);
  const entry=manifest.artifacts[target];
  ensure(entry.path === NATIVE_TARGETS[target] && Number.isSafeInteger(entry.size) &&
    entry.size > 0 && entry.size <= MAX_NATIVE_BYTES &&
    typeof entry.sha256 === 'string' && /^[a-f0-9]{64}$/.test(entry.sha256));
  const url=signedFirstPartyArtifactUrl(releaseOrigin,manifest.version,platform,arch);
  const response=await fetchImpl(url,{
    method:'GET',redirect:'error',credentials:'omit',referrerPolicy:'no-referrer',
    cache:'no-store',headers:{Accept:'application/octet-stream','Accept-Encoding':'identity'},
    signal:AbortSignal.timeout(FETCH_TIMEOUT_MS)
  });
  ensure(response && response.status === 200 && response.redirected === false &&
    response.url === url && response.headers && typeof response.headers.get === 'function' &&
    response.body && typeof response.body.getReader === 'function');
  const encoding=response.headers.get('content-encoding');
  ensure(encoding === null || encoding === 'identity');
  const length=response.headers.get('content-length');
  ensure(length === null || (/^\d+$/.test(length) && Number(length) === entry.size));
  const bytes=Buffer.alloc(entry.size);
  const reader=response.body.getReader();
  let received=0,complete=false;
  try {
    for(;;){
      const item=await reader.read();
      ensure(item && typeof item === 'object' && typeof item.done === 'boolean');
      if(item.done){complete=true;break;}
      const chunk=item.value;
      ensure(chunk instanceof Uint8Array && chunk.length > 0 &&
        received + chunk.length <= entry.size);
      bytes.set(chunk,received);received+=chunk.length;
    }
  }finally{
    if(!complete){try{await reader.cancel();}catch{}}
    try{reader.releaseLock();}catch{}
  }
  ensure(received === entry.size && signedSha(bytes) === entry.sha256);
  verifyNativeArtifact(manifest,platform,arch,bytes);
  return bytes;
}

function privateStage(root,raw,signature,relative,bytes) {
  const base=realpathSync('/tmp');
  ensure(base === '/tmp');
  const dir=mkdtempSync(path.join(base,'hwx-firstparty-'));
  try {
    chmodSync(dir,0o700);
    const st=lstatSync(dir);
    ensure(st.isDirectory() && !st.isSymbolicLink() && st.uid === ownerUid() &&
      (st.mode & 0o777) === 0o700);
    const release=path.join(dir,'release');
    const native=path.join(dir,'native');
    mkdirSync(release,{mode:0o700});mkdirSync(native,{mode:0o700});
    mkdirSync(path.dirname(path.join(dir,relative)),{mode:0o700});
    writeFileSync(path.join(release,'manifest.json'),raw,{flag:'wx',mode:0o400});
    writeFileSync(path.join(release,'manifest.sig'),signature,{flag:'wx',mode:0o400});
    const artifact=path.join(dir,relative);
    writeFileSync(artifact,bytes,{flag:'wx',mode:0o400});
    const s=lstatSync(artifact);
    ensure(s.isFile() && !s.isSymbolicLink() && s.uid === ownerUid() &&
      s.nlink === 1 && (s.mode & 0o777) === 0o400 && s.size === bytes.length);
    return dir;
  } catch(e) {rmSync(dir,{recursive:true,force:true});throw e;}
}

export async function launchFirstPartyVerifiedNative({root,platform,arch,pin,args,releaseOrigin,
  fetchImpl=globalThis.fetch},emit) {
  let stage=null;
  let exitCode=EXIT_UNAVAILABLE;
  try {
    ensure(platform === 'linux' && platform === process.platform &&
      arch === process.arch && ownerUid() > 0 && process.geteuid() === ownerUid() &&
      Array.isArray(args) && (args.length === 1 && args[0] === 'remote' ||
      args.length === 2 && args[0] === 'remote' && args[1] === '--logout'));
    // Release origin is a constant from reviewed npm source. Null means HOLD.
    signedFirstPartyArtifactUrl(releaseOrigin,pin?.version,platform,arch);
    const raw=readOwnedPackageFile(root,'release/manifest.json',MAX_MANIFEST_BYTES);
    const signature=readOwnedPackageFile(root,'release/manifest.sig',64,64);
    const manifest=verifyReleaseManifest(raw,signature,pin);
    const bytes=await downloadVerifiedFirstPartyArtifact({manifest,platform,arch,releaseOrigin,fetchImpl});
    ensure(linuxElfMatches(bytes,arch));
    stage=privateStage(root,raw,signature,manifest.artifacts[`${platform}-${arch}`].path,bytes);
    exitCode=await launchVerifiedNative({root:stage,platform,arch,pin,args},emit);
  } catch {
    emit('stderr','HWX_REMOTE_FIRSTPARTY_NATIVE_DENIED: no verified native release or launch.\n');
    exitCode=EXIT_UNAVAILABLE;
  } finally {
    if(stage!==null){
      try{rmSync(stage,{recursive:true,force:true});}
      catch{
        emit('stderr','HWX_REMOTE_FIRSTPARTY_CLEANUP_HOLD: owned staging requires inspection.\n');
        exitCode=EXIT_UNAVAILABLE;
      }
    }
  }
  return exitCode;
}

// SOURCE-INTEGRATED V2 PRODUCT branch: only the future genuinely signed and
// reviewed source pin can reach this code from cli.mjs. The live CLI still
// has RELEASE_EXECUTION_QUALIFIED=false, PRODUCT_V2_RELEASE_PIN=null and
// FIRST_PARTY_NATIVE_ORIGIN=null; this is NOT a release authorization.
// The digest and exact size are authenticated before the first network byte.
export async function downloadSignedProductV2Artifact({manifest,releaseOrigin,
  fetchImpl=globalThis.fetch}) {
  const entry=sourceOnlyVerifiedProductEntry(manifest);
  ensure(releaseOrigin==='https://downloads.hemingworks.app' &&
    typeof fetchImpl==='function' &&
    entry.path===PRODUCT_V2_PATH &&
    Number.isSafeInteger(entry.size) && entry.size>=4096 &&
    entry.size<=25*1024*1024 &&
    /^[a-f0-9]{64}$/.test(entry.sha256));
  const url=signedFirstPartyArtifactUrl(releaseOrigin,manifest.version,'linux','x64');
  const response=await fetchImpl(url,{
    method:'GET',redirect:'error',credentials:'omit',referrerPolicy:'no-referrer',
    cache:'no-store',headers:{Accept:'application/octet-stream','Accept-Encoding':'identity'},
    signal:AbortSignal.timeout(FETCH_TIMEOUT_MS)
  });
  ensure(response && response.status===200 && response.redirected===false &&
    response.url===url && response.headers &&
    typeof response.headers.get==='function' &&
    response.body && typeof response.body.getReader==='function');
  const enc=response.headers.get('content-encoding');
  ensure(enc===null||enc==='identity');
  const length=response.headers.get('content-length');
  ensure(length===null||(/^[0-9]+$/.test(length)&&Number(length)===entry.size));
  const bytes=Buffer.alloc(entry.size);
  const reader=response.body.getReader();
  let n=0,complete=false;
  try {
    for(;;){
      const r=await reader.read();
      ensure(r && typeof r.done==='boolean');
      if(r.done){complete=true;break;}
      ensure(r.value instanceof Uint8Array && r.value.length>0 &&
        n+r.value.length<=entry.size);
      bytes.set(r.value,n);n+=r.value.length;
    }
  }finally{
    if(!complete){try{await reader.cancel();}catch{}}
    try{reader.releaseLock();}catch{}
  }
  ensure(n===entry.size);
  sourceOnlyVerifiedArtifact(manifest,bytes);
  return bytes;
}

export async function launchFirstPartyProductV2Native({root,platform,arch,pin,args,
  releaseOrigin,fetchImpl=globalThis.fetch},emit) {
  let stage=null,exitCode=EXIT_UNAVAILABLE;
  try {
    ensure(platform==='linux' && arch==='x64' &&
      process.platform===platform && process.arch===arch &&
      ownerUid()>0 && process.geteuid()===ownerUid() &&
      Array.isArray(args) &&
      (args.length===1 && args[0]==='remote' ||
       args.length===2 && args[0]==='remote' && args[1]==='--logout'));
    // SOURCE_ONLY no release until the active CLI has a genuine approved
    // owner V2 PRODUCT pin and exact HTTPS origin. No fallback to old V1.
    ensure(releaseOrigin==='https://downloads.hemingworks.app' &&
      pin && typeof pin==='object');
    signedFirstPartyArtifactUrl(releaseOrigin,pin.version,platform,arch);
    const raw=readOwnedPackageFile(root,'release/manifest.json',8192);
    const signature=readOwnedPackageFile(root,'release/manifest.sig',64,64);
    const manifest=sourceOnlyVerifyProductManifestV2(
      raw,signature,Math.floor(Date.now()/1000),pin);
    // The signed content hash is checked BEFORE a network request.
    const bytes=await downloadSignedProductV2Artifact({manifest,releaseOrigin,fetchImpl});
    ensure(linuxElfMatches(bytes,arch));
    stage=privateStage(root,raw,signature,PRODUCT_V2_PATH,bytes);
    // The current native-launch path checks exact signature, version,
    // source fingerprint and same signed bytes AGAIN before spawn. The
    // signed public manifest is then copied into child cwd so Rust can
    // reverify its own ELF against source-pinned institutional owner key.
    exitCode=await launchVerifiedNative({root:stage,platform,arch,pin,args},emit);
  }catch{
    emit('stderr','HWX_REMOTE_FIRSTPARTY_PRODUCT_V2_DENIED: no verified release or launch.\n');
    exitCode=EXIT_UNAVAILABLE;
  }finally{
    if(stage!==null){
      try{rmSync(stage,{recursive:true,force:true});}
      catch{
        emit('stderr','HWX_REMOTE_FIRSTPARTY_CLEANUP_HOLD: owned stage requires inspection.\n');
        exitCode=EXIT_UNAVAILABLE;
      }
    }
  }
  return exitCode;
}
