# Building from source

The repository pins its SDK in `global.json` (.NET 10).

    dotnet build
    dotnet test

Build output goes to `$ONECRYPTO_ARTIFACTS` when that variable is set, otherwise to `artifacts/` in the checkout.

Other projects:

- `tests/AotSmoke`: NativeAOT publish and run.
- `tests/WasmSmoke`: browser-wasm; needs the `wasm-tools` workload, see its `run.sh`.
- `fuzz/`: SharpFuzz targets under libFuzzer, see [fuzz/README.md](../fuzz/README.md).
- `bench/`: BenchmarkDotNet, see [benchmarks.md](benchmarks.md).

## Clean room

OneCrypto is written from published specifications, standards and test vectors. Other implementations are used only as black-box programs to compare behaviour; their source is not read. Third-party test material and its terms are listed in [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md).
