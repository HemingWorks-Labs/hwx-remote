import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import * as cli from '../lib/cli.mjs';
import {PRODUCT_V2_RELEASE_PIN as pin,sourceOnlyVerifyProductManifestV2} from '../lib/public-linux-v2.mjs';
import {FIRST_PARTY_NATIVE_ORIGIN,downloadSignedProductV2Artifact} from '../lib/native-download.mjs';
import {RELEASE_PIN} from '../lib/native-release.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
const meta=JSON.parse(readFileSync(root+'package.json'));
const raw=readFileSync(root+'release/manifest.json'),sig=readFileSync(root+'release/manifest.sig'),m=JSON.parse(raw),sha=b=>createHash('sha256').update(b).digest('hex'),at=m.issuedAt+1;
test('public metadata and execution HOLD',()=>{
 assert.equal(meta.name,'@hemingworks-labs/hwx-remote');assert.equal(meta.repository.url,'git+https://github.com/HemingWorks-Labs/hwx-remote.git');assert.equal(meta.license,'MIT');assert.equal(meta.private,true);assert.deepEqual(meta.dependencies,{});assert.deepEqual(meta.optionalDependencies,{});
 assert.equal(cli.TARGET_PACKAGE,meta.name);assert.equal(cli.TARGET_COMMAND,'npx @hemingworks-labs/hwx-remote@latest remote');assert.equal(cli.RELEASE_EXECUTION_QUALIFIED,false);assert.equal(cli.LEGACY_V1_DISTRIBUTION_ADMITTED,false);assert.equal(RELEASE_PIN,null);assert.equal(FIRST_PARTY_NATIVE_ORIGIN,'https://downloads.hemingworks.app');assert(cli.nativePlatformSupported('linux','x64'));assert(!cli.nativePlatformSupported('linux','arm64'));
});
test('historical signature and exact bytes, not present-day validity',()=>{assert(Object.isFrozen(pin));assert.equal(sha(raw),pin.manifestSha256);assert.equal(sha(raw),'2f7ed8de502a78f7a9af07124baa211511cb68a96f949e9718c20df3e68a10ea');assert.equal(sha(sig),'2d1f192ef8ae1c28778e13dee9e5712b4bd8938ab3e05e469dd4a90255d732e0');assert.equal(m.artifacts['linux-x64'].sha256,'2ffe46ab31c552456ab55e02521e78d71566f62f5db5a13e9f32059b9f6bb4eb');assert.doesNotThrow(()=>sourceOnlyVerifyProductManifestV2(raw,sig,at,pin));});
for(const [name,a,b,t,p] of [['tampered manifest',Buffer.from(raw.map((v,i)=>i===10?v^1:v)),sig,at,pin],['tampered signature',raw,Buffer.from(sig.map((v,i)=>i===0?v^1:v)),at,pin],['expiry',raw,sig,m.expiresAt,pin],['wrong version',raw,sig,at,{...pin,version:'0.1.1'}],['wrong fingerprint',raw,sig,at,{...pin,ownerPublicSpkiSha256:'0'.repeat(64)}]])test('reject '+name,()=>assert.throws(()=>sourceOnlyVerifyProductManifestV2(a,b,t,p)));
test('unverified manifest rejected before fetch',async()=>{let calls=0;await assert.rejects(downloadSignedProductV2Artifact({manifest:m,releaseOrigin:FIRST_PARTY_NATIVE_ORIGIN,fetchImpl:async()=>{calls++;throw Error('unexpected fetch')}}));assert.equal(calls,0);});
test('wrong origin rejected before fetch',async()=>{const verified=sourceOnlyVerifyProductManifestV2(raw,sig,at,pin);let calls=0;await assert.rejects(downloadSignedProductV2Artifact({manifest:verified,releaseOrigin:'https://example.invalid',fetchImpl:async()=>{calls++;throw Error('unexpected fetch')}}));assert.equal(calls,0);});
for(const [args,status,msg] of [[['--version'],0,'0.1.0 (SIGNED_REVIEW_ONLY_NOT_PUBLISHED)'],[['--help'],0,'native execution remain disabled'],[['remote'],78,'NATIVE_RELEASE_UNAVAILABLE'],[['remote','--logout'],78,'NATIVE_RELEASE_UNAVAILABLE'],[['logout'],64,'INVALID_COMMAND'],[['remote','--url','https://example.invalid'],64,'INVALID_COMMAND']])test('CLI '+args.join(' '),()=>{const r=spawnSync(process.execPath,[root+'bin/hwx-remote.mjs',...args],{encoding:'utf8',timeout:10000});assert.equal(r.status,status);assert((r.stdout+r.stderr).includes(msg));assert(!(r.stdout+r.stderr).includes('Device ready'));});

test('persistent dual-use declaration in the exact held package',()=>{
  assert.deepEqual(meta.contentPolicy,{class:'dual-use'});
  assert.equal(meta.files.filter(p=>p==='DISCLOSURE').length,1);
  assert.equal(meta.private,true);
  assert.equal(cli.RELEASE_EXECUTION_QUALIFIED,false);
  const text=readFileSync(root+'DISCLOSURE','utf8');
  for(const fragment of ['explicitly owner-authorized','security-relevant','refuses native','revocable device authorization','not the proprietary native client'])assert(text.includes(fragment));
});
