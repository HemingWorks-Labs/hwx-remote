# HWX Remote

Public Node.js launcher for the HemingWorks remote device service.

**Source review only. Not published on npm.** The review package remains private and its CLI cannot start native pairing or logout. Linux x64 is the only signed native target at present.

Future official command after release approval:

```sh
npx @hemingworks-labs/hwx-remote@latest remote
```

The launcher verifies the institutional Ed25519 signature, signed release identity and validity, and the exact size and SHA-256 of the native artifact from the fixed HTTPS origin https://downloads.hemingworks.app. The Rust executable is not bundled with npm. Device pairing requires separate server-issued authorization and browser consent.

## Local review

Node.js 22 or later; no npm dependencies.

```sh
npm run check
npm run test:offline
npm pack --offline --ignore-scripts --dry-run
```

The manual validation workflow has no publishing or OIDC permission.

## Dual-use disclosure

HWX Remote has security-relevant remote access functionality. See
[DISCLOSURE](DISCLOSURE) for its intended legitimate use and current
source-review limitations. The package declares `contentPolicy.class` as
`dual-use`. This declaration is not an npm approval or release authorization.

## License

The public launcher source, tests and documentation are MIT licensed; see [LICENSE](LICENSE). This license does not grant rights to the separately distributed proprietary Rust executable, its source or the hosted HemingWorks service. The signed release files authenticate the native artifact; they do not grant a license to it.
