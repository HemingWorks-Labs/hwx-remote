import { NATIVE_TARGETS, RELEASE_PIN } from "./native-release.mjs";
import {PRODUCT_V2_RELEASE_PIN} from "./public-linux-v2.mjs";
import { FIRST_PARTY_NATIVE_ORIGIN, launchFirstPartyVerifiedNative,
  launchFirstPartyProductV2Native } from "./native-download.mjs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import packageMetadata from "../package.json" with { type: "json" };

// A pin proves release integrity, not a product grant. Change this only
// in a qualified reviewed release after real native admission/WSS evidence.
export const RELEASE_EXECUTION_QUALIFIED = false;
// V1 six-target legacy manifest lacks PUBLIC_PRODUCT V2 domain. It is not a
// permitted fallback for new owner-signed Linux V2 releases, even if pinned.
export const LEGACY_V1_DISTRIBUTION_ADMITTED = false;
const PACKAGE_ROOT = path.resolve(fileURLToPath(new URL("..", import.meta.url)));

// HWX Remote future npm bootstrap. Deliberately NO device authorization,
// network request, download, executable spawn, or runtime grant until a
// signed native release, reviewed first-party origin and real server-side
// pairing are fully qualified. No native payload is packaged in npm.
export const TARGET_PACKAGE = "@hemingworks-labs/hwx-remote";
export const TARGET_COMMAND = "npx @hemingworks-labs/hwx-remote@latest remote";
export const PRODUCT_STATE = "SIGNED_REVIEW_ONLY_NOT_PUBLISHED";
export const EXIT_USAGE = 64;
export const EXIT_UNAVAILABLE = 78;

export function nativePlatformSupported(platform, arch) {
  return platform === 'linux' && arch === 'x64';
}

export function dispatch(args, system, emit) {
  const stdout = (text) => emit("stdout", text);
  const stderr = (text) => emit("stderr", text);
  if (args.length === 1 && (args[0] === "--help" || args[0] === "help")) {
    stdout("HWX Remote - public source review 0.1.0 (not published)\n");
    stdout("Linux x64 only. Native artifact signed and HTTPS delivery verified.\n");
    stdout("Pairing and native execution remain disabled in this review package.\n");
    stdout("Do not use the public npm command before release approval.\n");
    return 0;
  }
  if (args.length === 1 && args[0] === "--version") {
    stdout(packageMetadata.version + " (" + PRODUCT_STATE + ")\n");
    return 0;
  }
  const isRemote = args.length === 1 && args[0] === "remote";
  const isLocalLogout = args.length === 2 && args[0] === "remote" && args[1] === "--logout";
  if (!isRemote && !isLocalLogout) {
    stderr("HWX_REMOTE_INVALID_COMMAND: expected remote, remote --logout or --help.\n");
    return EXIT_USAGE;
  }
  if (!nativePlatformSupported(system.platform, system.arch)) {
    stderr("HWX_REMOTE_UNSUPPORTED_PLATFORM: no verified Rust build for this OS/architecture.\n");
    return EXIT_UNAVAILABLE;
  }
  if (isLocalLogout) {
    stderr("HWX_REMOTE_NATIVE_RELEASE_UNAVAILABLE: local logout requires the verified Rust agent; no local state was changed. Server revocation is a separate authenticated action.\n");
    return EXIT_UNAVAILABLE;
  }
  // No caller-selected binary path or remote URL, no PATH search, and no
  // fallback to an unauthenticated Node command executor.
  stderr("HWX_REMOTE_NATIVE_RELEASE_UNAVAILABLE: signed review package; native execution and productive pairing are not admitted.\n");
  stderr("The proposed npm command must not be used for real pairing yet.\n");
  return EXIT_UNAVAILABLE;
}

export async function main(args, system, io) {
  const emit=(stream,msg)=>io[stream].write(msg);
  const remote=args.length===1&&args[0]==="remote";
  const logout=args.length===2&&args[0]==="remote"&&args[1]==="--logout";
  // A genuine source-pinned PUBLIC_PRODUCT Ed25519 V2 manifest is
  // required; an authentic V2 signature exists, but this review CLI
  // intentionally keeps execution disabled.
  if (RELEASE_EXECUTION_QUALIFIED && PRODUCT_V2_RELEASE_PIN !== null &&
      packageMetadata.name === TARGET_PACKAGE &&
      packageMetadata.version === PRODUCT_V2_RELEASE_PIN.version &&
      FIRST_PARTY_NATIVE_ORIGIN !== null &&
      (remote||logout) && system.platform === 'linux' && system.arch === 'x64') {
    return launchFirstPartyProductV2Native({root:PACKAGE_ROOT,platform:system.platform,
      arch:system.arch,pin:PRODUCT_V2_RELEASE_PIN,args,
      releaseOrigin:FIRST_PARTY_NATIVE_ORIGIN},emit);
  }
  // No silent signature downgrade when V2 release is selected.
  if (PRODUCT_V2_RELEASE_PIN !== null) return dispatch(args,system,emit);
  if (LEGACY_V1_DISTRIBUTION_ADMITTED &&
      RELEASE_EXECUTION_QUALIFIED && RELEASE_PIN !== null &&
      packageMetadata.name === TARGET_PACKAGE &&
      packageMetadata.version === RELEASE_PIN.version &&
      FIRST_PARTY_NATIVE_ORIGIN !== null &&
      (remote||logout) && nativePlatformSupported(system.platform, system.arch)) {
    return launchFirstPartyVerifiedNative({root:PACKAGE_ROOT,platform:system.platform,
      arch:system.arch,pin:RELEASE_PIN,args,
      releaseOrigin:FIRST_PARTY_NATIVE_ORIGIN},emit);
  }
  return dispatch(args,system,emit);
}
