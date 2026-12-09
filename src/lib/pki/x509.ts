/**
 * Single entry point for @peculiar/x509.
 *
 * @peculiar/x509 depends on tsyringe, which refuses to load unless a
 * `Reflect.getMetadata` polyfill exists. The `reflect-metadata` package is not
 * a dependency of this repo, so we install a tiny WeakMap-backed shim (only
 * the functions tsyringe uses) before loading x509, and point x509 at Node's
 * WebCrypto. All PKI modules import x509 from here.
 */
import "./reflect-shim";
import * as x509 from "@peculiar/x509";

x509.cryptoProvider.set(globalThis.crypto as Crypto);

export * from "@peculiar/x509";
