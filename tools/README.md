# tools

Scripts that fetch and pin oracle binaries, vector suites and corpora, and generators for test fixtures. Large downloads go to a cache outside the checkout and are never committed.

`extract-autocrypt-vectors.py <level1.html>` extracts the examples of the Autocrypt Level 1 specification (header, setup message and code, secret key, gossip message) into `testdata/openpgp/autocrypt/`.

`gate.sh <stage>` runs one stage of the release gate on a Linux or macOS machine from a checkout: `fetch` (vector suites and OpenSSL), `build`, `core`, `projects`, `validation` (x509-limbo, PKITS, BetterTLS and the OpenSSL/Go differential), `aot`, `wasm`, `browser`, `fuzz` and `dotnet` (macOS SDK install). State and results go to `GATE_HOME` (default `.cache/gate`).
