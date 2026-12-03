# Reverse-engineering coverage roadmap

The release hardening work makes current boundaries machine-visible. The
following are engineering frontiers, not current production claims:

- Replace synthetic single-function managed-bytecode graphs with real container,
  method, exception-region, and metadata parsing for WASM, JVM, DEX, CIL, BEAM,
  Lua, Python bytecode, and V8 Ignition.
- Expand the benchmark matrix beyond Linux x86-64 ELF to PE, Mach-O, firmware,
  mobile packages, managed runtimes, and additional CPU architectures.
- Run the paired reconstruction quality benchmark on an independently held-out
  corpus against versioned baselines. Measure AI report quality separately
  against binary-backed evidence and account for latency and cost.
- Validate privacy mode against a documented local gateway deployment and add
  operating-system-level network-isolation integration tests.
