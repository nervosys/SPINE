# spine-wasm

WebAssembly runtime for SPINE Binary (HLB) execution

Part of [SPINE](https://github.com/nervosys/SPINE), an agentic-first web
stack. This crate is published from the SPINE workspace and versioned with
it; see the [workspace README](https://github.com/nervosys/SPINE#readme) for
how the pieces fit together and the
[CHANGELOG](https://github.com/nervosys/SPINE/blob/master/CHANGELOG.md) for
what changed in this release.

## Documentation

API documentation: <https://docs.rs/spine-wasm>

## Limits

`WasmRuntime::execute` runs untrusted programs, so every resource a program
can use is bounded. Exceeding a host budget stops the program and returns an
error that names the budget. All are `pub const` in the crate root.

| Limit | Value | What it bounds |
| --- | --- | --- |
| `MAX_INSTRUCTIONS` | 65,536 | instructions per program (`spine_protocol::MAX_PROGRAM_INSTRUCTIONS`): refused while the command is decoded, and again before any compiling |
| `MAX_STRING_DATA_BYTES` | 64 KiB | string data a program carries (the guest memory is one page) |
| `DEFAULT_FUEL_BUDGET` | 1,000,000,000 | guest instructions plus host work, per run |
| `DEFAULT_EXECUTION_DEADLINE` | 2 s | wall-clock time of the guest, from its start, checked at every host call and, by epoch interruption, at function entries and loop headers; `WasmRuntime::with_deadline` changes it |
| `EPOCH_TICK` | 100 ms | period of the epoch ticker thread each `WasmRuntime` runs; the epoch check is accurate to about one tick |
| `HOST_CALL_FUEL` | 64 | fuel charged per host call, plus one unit per byte it reads or scans |
| `DEFAULT_MAX_MEMORY_PAGES` | 256 (16 MiB) | guest linear memory, enforced by a wasmtime `ResourceLimiter` |
| `MAX_STACK_DEPTH` | 1,024 | host value stack |
| `MAX_VALUE_BYTES` | 64 KiB | one host value, including a string built by concat or add |
| `MAX_VALUE_DEPTH` | 64 | nesting of one value |
| `MAX_LIVE_BYTES` | 1 MiB | all live host values together |
| `MAX_ELEMENTS` / `MAX_EVENTS` / `MAX_ACTIONS` | 4,096 / 4,096 / 64 | elements, events and actions one run may produce |
| `MAX_CALL_ARGS` | 32 | `num_args` of a call |
| `MAX_LATENT_STREAMS` / `MAX_LATENT_DIMS` | 256 / 16,384 | latent vectors and their size |

Sizes are checked before anything is allocated. Fuel bounds the work, and
`DEFAULT_EXECUTION_DEADLINE` bounds the time: a run past it is stopped at its
next check with `host budget exceeded: deadline`. The generated guest is one
loop-free function that works through host calls, so the check in each host
call sees every step; wasmtime epoch interruption (a ticker thread advances
the epoch every `EPOCH_TICK`; wasmtime checks it at function entry and loop
headers) is the second line, and stops a loop with no host call should one
ever get into the guest. It runs from the moment the guest starts: building,
parsing and compiling the module come before it and are bounded by
`MAX_INSTRUCTIONS`, and one host call is not interrupted (each is bounded by
the byte and value budgets).
`WasmStats::memory_used_bytes` is the guest's linear memory, not the host
values.

## Workspace dependencies

- `spine-compiler`
- `spine-protocol`

## License

AGPL-3.0-or-later. See [LICENSE](https://github.com/nervosys/SPINE/blob/master/LICENSE).
