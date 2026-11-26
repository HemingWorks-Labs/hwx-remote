// Source-qualified handoff only. Production gates and release pins stay separate.
// No installer, download, shell, user-selected binary, or authorization logic.
import {
  constants as F, lstatSync, fstatSync, openSync, closeSync, readSync,
  realpathSync, mkdtempSync, mkdirSync, chmodSync, writeFileSync, unlinkSync, rmdirSync
} from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { verifyReleaseManifest, verifyNativeArtifact, NATIVE_TARGETS } from "./native-release.mjs";
import {sourceOnlyVerifyProductManifestV2,sourceOnlyVerifiedArtifact,PATH as PRODUCT_V2_PATH} from './public-linux-v2.mjs';

const MAX_MANIFEST=65536;
const MAX_ARTIFACT=128*1024*1024;
export const EXIT_UNAVAILABLE=78;
const deny=()=>{throw new Error("HWX_REMOTE_NATIVE_HANDOFF_DENIED");};
const must=ok=>{if(!ok)deny();};
const uid=()=>typeof process.getuid==="function"?process.getuid():-1;
const same=(a,b)=>a.dev===b.dev&&a.ino===b.ino&&a.size===b.size;
const trustedOwner=s=>s.uid===0||s.uid===uid();

// npm may create group-writable entries under an owner-only 0700
// ancestor. No other UID can traverse that boundary; still deny other-write,
// untrusted ownership, links and writable ancestry outside the boundary.
const modeTrusted=(s,privateAncestor)=>!(s.mode&0o022)||
  (privateAncestor&&!(s.mode&0o002));
function checkDir(p,allowSticky=false,privateAncestor=false){
  const s=lstatSync(p);
  must(s.isDirectory()&&!s.isSymbolicLink()&&trustedOwner(s));
  must(modeTrusted(s,privateAncestor)||(allowSticky&&s.uid===0&&(s.mode&0o1000)!==0));
  return privateAncestor||(s.uid===uid()&&(s.mode&0o077)===0);
}
function checkTree(root){
  must(path.isAbsolute(root));
  must(root===realpathSync(root));
  const parts=root.split(path.sep).filter(Boolean);
  let p=path.parse(root).root;
  let privateAncestor=checkDir(p,true);
  for(const part of parts){p=path.join(p,part);privateAncestor=checkDir(p,true,privateAncestor);}
  return privateAncestor;
}
function readFixed(root,rel,max,expected=null){
  must(typeof rel==="string"&&/^[a-zA-Z0-9._/-]+$/.test(rel));
  const parts=rel.split("/");
  must(parts.every(p=>p&&p!=="."&&p!==".."));
  let p=root,privateAncestor=checkTree(root);
  for(const part of parts.slice(0,-1)){p=path.join(p,part);privateAncestor=checkDir(p,false,privateAncestor);}
  p=path.join(p,parts.at(-1));
  const a=lstatSync(p);
  must(a.isFile()&&!a.isSymbolicLink()&&a.nlink===1&&trustedOwner(a)&&
    modeTrusted(a,privateAncestor)&&a.size>0&&a.size<=max&&(expected===null||a.size===expected));
  must(typeof F.O_NOFOLLOW==="number"&&typeof F.O_NONBLOCK==="number");
  const fd=openSync(p,F.O_RDONLY|F.O_NOFOLLOW|F.O_NONBLOCK);
  try{
    const b=fstatSync(fd);
    must(b.isFile()&&b.nlink===1&&trustedOwner(b)&&modeTrusted(b,privateAncestor)&&same(a,b));
    // Limit actual read as well as metadata size; don't allocate for growth.
    const bytes=Buffer.alloc(b.size);
    let n=0;
    // readFileSync(fd) can read beyond the stat size under concurrent writes.
    // Use a bounded exact-length read instead.
    while(n<bytes.length){
      const r=readSync(fd,bytes,n,bytes.length-n,n);
      must(r>0);n+=r;
    }
    must(same(b,fstatSync(fd))&&same(b,lstatSync(p)));
    return bytes;
  } finally {closeSync(fd);}
}

export function linuxElfMatches(bytes,arch){
  if(!Buffer.isBuffer(bytes)||bytes.length<64)return false;
  if(!bytes.subarray(0,4).equals(Buffer.from([0x7f,0x45,0x4c,0x46])))return false;
  const machine={x64:62,arm64:183}[arch];
  return (arch==="x64"||arch==="arm64")&&bytes[4]===2&&bytes[5]===1&&bytes[6]===1&&
    (bytes[7]===0||bytes[7]===3)&&[2,3].includes(bytes.readUInt16LE(16))&&
    bytes.readUInt16LE(18)===machine&&bytes.readUInt32LE(20)===1&&bytes.readUInt16LE(52)===64;
}

export function nativeEnvironment(env=process.env){
  // No NODE_OPTIONS, NPM_* tokens, SSH agent, proxies, LD_*/DYLD_*,
  // arbitrary HWX overrides, or browser command override reach native code.
  const clean={PATH:"/usr/bin:/bin",LANG:"C.UTF-8"};
  for(const name of ["HOME","USER","LOGNAME","LANG","LC_ALL","LC_CTYPE","TERM",
    "COLORTERM","DISPLAY","WAYLAND_DISPLAY","XDG_RUNTIME_DIR","XDG_CONFIG_HOME",
    "XDG_DATA_HOME","XDG_STATE_HOME","DBUS_SESSION_BUS_ADDRESS","XAUTHORITY"]){
    const value=env[name];
    if(typeof value==="string"&&value.length<=4096&&!value.includes("\0"))clean[name]=value;
  }
  return clean;
}
const exactArgs=args=>Array.isArray(args)&&
  (args.length===1&&args[0]==="remote"||
   args.length===2&&args[0]==="remote"&&args[1]==="--logout");

// Exposed for offline tests with generated fixture pins. The executable
// entrypoint passes only its reviewed static source pin, never user input.
// Linux is the only currently implemented handoff; other OSs fail closed.
export function prepareLinuxNative({root,platform,arch,pin,args}){
  must(platform===process.platform&&arch===process.arch&&platform==="linux"&&
    uid()>0&&process.geteuid()===uid()&&exactArgs(args));
  must(Object.hasOwn(NATIVE_TARGETS,platform+"-"+arch));
  checkTree(root);
  const raw=readFixed(root,"release/manifest.json",MAX_MANIFEST);
  const signature=readFixed(root,"release/manifest.sig",64,64);
  // V2 is an explicitly domain-separated PRODUCT manifest, never a V1
  // fallback. The actual source pin remains NULL until owner release Gate.
  const productV2 = pin !== null && typeof pin === "object" &&
    Object.hasOwn(pin,"ownerPublicSpkiSha256");
  if(productV2)must(platform==="linux"&&arch==="x64");
  const manifest=productV2
    ?sourceOnlyVerifyProductManifestV2(raw,signature,Math.floor(Date.now()/1000),pin)
    :verifyReleaseManifest(raw,signature,pin);
  const entry=manifest.artifacts[platform+"-"+arch];
  must(entry.size<=MAX_ARTIFACT && (!productV2||entry.path===PRODUCT_V2_PATH));
  const bytes=readFixed(root,entry.path,MAX_ARTIFACT,entry.size);
  const descriptor=productV2
    ?sourceOnlyVerifiedArtifact(manifest,bytes)
    :verifyNativeArtifact(manifest,platform,arch,bytes);
  must(linuxElfMatches(bytes,arch));
  // Copy exactly verified bytes to a newly created owner-only directory.
  // There is no execution from the package pathname or after a new download.
  // Same-UID/root compromise is outside BASE; do not claim protection from it.
  const tmp=realpathSync("/tmp");
  checkTree(tmp);
  const dir=mkdtempSync(path.join(tmp,"hwx-remote-"));
  const binary=path.join(dir,"hwx-device");
  let created=false,createdRelease=false,createdManifest=false,createdSignature=false;
  function cleanup(){
    if(createdSignature){unlinkSync(path.join(dir,"release/manifest.sig"));createdSignature=false;}
    if(createdManifest){unlinkSync(path.join(dir,"release/manifest.json"));createdManifest=false;}
    if(createdRelease){rmdirSync(path.join(dir,"release"));createdRelease=false;}
    if(created){unlinkSync(binary);created=false;}
    rmdirSync(dir);
  }
  try{
    chmodSync(dir,0o700);
    const d=lstatSync(dir);
    must(d.isDirectory()&&!d.isSymbolicLink()&&d.uid===uid()&&(d.mode&0o777)===0o700);
    // Exclusive creation; file is not executable until full write succeeds.
    const fd=openSync(binary,F.O_WRONLY|F.O_CREAT|F.O_EXCL|F.O_NOFOLLOW,0o400);
    created=true;
    try{writeFileSync(fd,bytes);}finally{closeSync(fd);}
    chmodSync(binary,0o500);
    const readback=readFixed(dir,"hwx-device",MAX_ARTIFACT,descriptor.size);
    must(createHash("sha256").update(readback).digest("hex")===descriptor.sha256);
    const s=lstatSync(binary);
    must(s.uid===uid()&&(s.mode&0o777)===0o500&&s.nlink===1);
    if(productV2){
      // A native first-install can independently verify the owner-signed
      // PRODUCT manifest against its own /proc/self/exe bytes, without a
      // circular built-in hash of its own ELF. Preserve the exact signed
      // public bytes in the SAME private executable directory.
      const releaseDir=path.join(dir,'release');
      mkdirSync(releaseDir,{mode:0o700});createdRelease=true;
      for(const [name,data] of [
        ['manifest.json',raw],['manifest.sig',signature]]){
        const file=path.join(releaseDir,name);
        const fd=openSync(file,F.O_WRONLY|F.O_CREAT|F.O_EXCL|F.O_NOFOLLOW,0o400);
        if(name==='manifest.json')createdManifest=true;else createdSignature=true;
        try{writeFileSync(fd,data);}finally{closeSync(fd);}
        const m=lstatSync(file);
        must(m.isFile()&&!m.isSymbolicLink()&&m.uid===uid()
          &&m.nlink===1&&(m.mode&0o777)===0o400&&m.size===data.length);
      }
    }
    return Object.freeze({binary,dir,args:Object.freeze([...args]),cleanup});
  }catch(e){try{cleanup();}catch{}throw e;}
}

const SIGNAL_STATUS=Object.freeze({SIGHUP:129,SIGINT:130,SIGTERM:143,SIGKILL:137});

export async function launchVerifiedNative(options,emit){
  let candidate;
  try{candidate=prepareLinuxNative(options);}
  catch{emit("stderr","HWX_REMOTE_NATIVE_HANDOFF_DENIED: no native process started.\n");return EXIT_UNAVAILABLE;}
  let code=EXIT_UNAVAILABLE;
  try{
    code=await new Promise(resolve=>{
      let child,stopSignal=null,timer=null,finished=false;
      const signals=["SIGINT","SIGTERM","SIGHUP"];
      const handlers=new Map();
      function finish(status){
        if(finished)return;finished=true;
        if(timer)clearTimeout(timer);
        for(const [s,h] of handlers)process.removeListener(s,h);
        resolve(status);
      }
      function stop(signal){
        if(stopSignal||finished)return;
        stopSignal=signal;
        try{child.kill(signal);}catch{}
        timer=setTimeout(()=>{if(!finished){try{child.kill("SIGKILL");}catch{}}},5000);
      }
      try{
        child=spawn(candidate.binary,candidate.args,{
          cwd:candidate.dir,env:{...nativeEnvironment(),HWX_REMOTE_LAUNCHER_PID:String(process.pid)},stdio:"inherit",shell:false,
          detached:false,windowsHide:false
        });
        for(const signal of signals){
          const h=()=>stop(signal);handlers.set(signal,h);process.on(signal,h);
        }
        child.once("error",()=>finish(EXIT_UNAVAILABLE));
        child.once("close",(status,signal)=>finish(
          stopSignal?SIGNAL_STATUS[stopSignal]:Number.isInteger(status)?status:SIGNAL_STATUS[signal]??1));
      }catch{finish(EXIT_UNAVAILABLE);}
    });
  }finally{
    try{candidate.cleanup();}
    catch{emit("stderr","HWX_REMOTE_NATIVE_CLEANUP_HOLD: local transient path requires inspection.\n");code=EXIT_UNAVAILABLE;}
  }
  // Never generate "Device ready" or interpret a native exit as authorization.
  return code;
}

