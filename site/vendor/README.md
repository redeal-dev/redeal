# Vendored noble packages

Self-contained ESM bundle, no network or package-manager install needed at deploy time.
Caddy serves this directory as static files under `site/vendor/`.

## Versions and sources

- `@noble/post-quantum` 0.8.0 — `https://registry.npmjs.org/@noble/post-quantum/-/post-quantum-0.8.0.tgz`
  - `post-quantum/ml-dsa.js` (ML-DSA entry; app uses `ml_dsa65.verify(sig, msg, pk)`)
  - `post-quantum/utils.js`
  - `post-quantum/LICENSE`
- `@noble/hashes` 2.5.0 — `https://registry.npmjs.org/@noble/hashes/-/hashes-2.5.0.tgz`
  - `hashes/sha2.js`, `hashes/sha3.js`, `hashes/utils.js`, `hashes/_md.js`,
    `hashes/_u64.js` (import closure plus sha2 for SHA-256)
  - `hashes/LICENSE`

## Import rewrite

Files were copied verbatim from the tarballs except every bare package
specifier was rewritten to a relative `.js` path, including specifiers in
doc-comment examples, so no bare specifiers remain anywhere in this tree:

- In `post-quantum/`: the hashes package subpath became `../hashes/X` and
  the post-quantum package subpath became `./X`.
- In `hashes/`: the hashes package subpath became `./X`.

Verify that no package-name specifiers remain in the `.js` files and that
every `from` path starts with `./` or `../`.

## Integrity

`SHA256SUMS` lists `shasum -a 256` of every vendored file in this directory.
Verify from this directory with `shasum -c SHA256SUMS`.
