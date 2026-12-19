# Workspace `unsafe` & FFI Audit (`src/`)

Date: 2026-12-17 (updated with Miri dynamic verification)  
Scope: All 20 crates in the root workspace (`src/`) plus `research/spine-kernel`.  
Tooling: Audited manually and verified dynamically with `cargo +nightly miri test` (`MIRIFLAGS=-Zmiri-disable-isolation`) on Windows x86_64. Every non-test `unsafe` site in `src/` and `research/spine-kernel` was inspected, soundness/UB bugs were fixed (8 `unsafe` blocks removed in `src/` + `SeqLock<T>` data-race UB eliminated in `research/spine-kernel`), and all unit/integration tests pass under `cargo clippy --workspace --all-targets -- -D warnings`.

## Dynamic Miri Verification Results (`cargo +nightly miri test`, 2026-12-17)

| Crate / Target | Tests Passed under Miri | Findings & Scope Notes |
| --- | --- | --- |
| `spine-cbor` (`--lib`) | **31 / 31 passed** (`0` UB, `0` leaks) | Full deterministic CBOR scanner/encoder/decoder verified cleanly. |
| `spine-ffi` (`--lib`, non-`scraper`/non-IOCP C ABI) | **21 / 21 passed** (`0` UB, `0` leaks) | All C ABI null-pointer guards, invalid-UTF-8 checks, `compile_hls`, `version`, `free_string`, and concurrent FFI paths verified. Upstream `scraper 0.18.1` (`selectors 0.25.0`/`servo_arc 0.3.0`) triggers Stacked/Tree Borrows UB inside third-party code, and `spine_connect` invokes Windows `CreateIoCompletionPort` (unsupported by Miri). |
| `spine-stream` (`latent::tests`, `channel::tests::test_spsc_ring_buffer`) | **6 / 6 passed** (`0` UB, `0` leaks) | Verifies safe `latent` serialization and the `MaybeUninit` `SpscRingBuffer` `unsafe` path. |
| `spine-transport` (`buffer::tests` ring/vectored/slab + `rdma::tests`) | **9 / 9 passed** (`0` UB, `0` leaks) | Confirms `RingBuffer` and `LocalShmRdma` rewrites are free of aliasing UB, UAF, and leaks (`test_hierarchical_allocator` omitted only for Miri interpreter runtime on large zero-init buffers). |
| `research/spine-kernel` (`alloc`, `atomic`, `cache`, `ring`, `syscall::test_get_cpu`) | **18 / 18 passed** (`0` UB) | **Caught and fixed real UB**: `SeqLock<T>::read()` in `research/spine-kernel/src/atomic.rs` performed non-atomic `UnsafeCell` reads concurrently with writes (C++/Rust memory-model data-race UB). Replaced with `std::sync::RwLock<T>` + monotonic sequence counter; `test_seq_lock` and `test_seq_lock_concurrent_writers` now pass Miri cleanly. Direct Windows `VirtualAlloc` (`test_mmap`), hardware SIMD intrinsics, and 40k-iter spin-loop benchmarks are outside Miri. |

## Summary of Findings & Fixes

| File | Finding | Disposition |
| --- | --- | --- |
| `src/spine-ffi/src/lib.rs` | `to_str` fabricated `&'static str` from transient caller `*const c_char` without being marked `unsafe fn`; `extern "C"` functions did not catch Rust panics across the FFI boundary (UB on unwind). | **Fixed**: Changed `to_str` to `unsafe fn to_str<'a>(ptr: *const c_char) -> Option<&'a str>` and wrapped every `extern "C"` entry point in `std::panic::catch_unwind(AssertUnwindSafe(...))` returning `NULL`/`-1` and setting `LAST_ERROR`. Added invalid-UTF-8 test. |
| `src/spine-stream/src/latent.rs` | Two `unsafe` raw-pointer casts (`slice::from_raw_parts` and `ptr::copy_nonoverlapping`) serialized/deserialized `f32` slices assuming host endianness and unchecked `dimensions * 4` multiplication. | **Eliminated (2 `unsafe` blocks removed)**: Replaced with safe `f32::to_le_bytes` / `Buf::get_f32_le` and `checked_mul(4)`. |
| `src/spine-transport/src/buffer.rs` | `RingBuffer::write(&self)` cast `&Box<[u8]>` to `*mut u8` without `UnsafeCell` (aliasing UB) and implemented `unsafe impl Sync` despite unsynchronized concurrent `&self` writes. | **Eliminated (4 `unsafe` blocks removed)**: Replaced with `parking_lot::Mutex<RingBufferInner>`, preserving the exact `&self` API with sound `Send + Sync` and zero `unsafe`. |
| `src/spine-transport/src/rdma.rs` | `LocalShmRdma` stored raw `(ptr, size)` pairs in `registry` (use-after-free if a registered `Arc<ShmRegBuffer>` was dropped) and omitted `+ remote_off` when copying to/from `remote_base`. | **Eliminated (2 `unsafe` blocks removed)**: Replaced raw pointers with `(base, Weak<ShmRegBuffer>)`, validated liveness via `Weak::upgrade`, fixed `remote_off` slicing, added `checked_add`, and used `copy_within` for self-overlapping buffers. |
| `research/spine-kernel/src/atomic.rs` | `SeqLock<T>::read()` performed non-atomic reads through `UnsafeCell` concurrently with `write()` (data-race UB caught dynamically by Miri). | **Eliminated (2 `unsafe` blocks + `unsafe impl Send/Sync` removed)**: Replaced `UnsafeCell<T>` with `std::sync::RwLock<T>` while preserving the monotonic even/odd `sequence()` counter API. Verified clean under Miri (`test_seq_lock` + `test_seq_lock_concurrent_writers`). |

## Remaining `unsafe` Inventory in `src/`

After the 8 eliminations above, non-test `unsafe` in `src/` exists in only three bounded areas:

1. **`src/spine-ffi/src/lib.rs`** (13 `pub unsafe extern "C" fn` entry points + `unsafe fn to_str<'a>`):
   - Required by the C ABI boundary (`CStr::from_ptr`, `CString::from_raw`, `Box::from_raw`, raw handle dereference).
   - Safety invariants: every pointer checked for null before dereference; all borrowed string slices scoped to the FFI call lifetime; all panics caught before crossing `extern "C"`; returned strings freed exclusively by `spine_free_string`; opaque handles freed exclusively by `spine_disconnect`.
2. **`src/spine-stream/src/channel.rs`** (`SpscRingBuffer::try_pop` line 488, `unsafe impl<T: Send> Send for SpscRingBuffer<T>` line 535):
   - `try_push(&mut self)` and `try_pop(&mut self)` require exclusive `&mut self`, guaranteeing single-owner access at compile time; `capacity` is always a nonzero power of two (`capacity.next_power_of_two()`); `assume_init_read()` runs only when `tail < head` (slot was initialized by `try_push`), immediately followed by advancing `tail`; `Drop` drains all remaining initialized slots.
   - `Send` holds whenever `T: Send` because `Box<[MaybeUninit<T>]>` is owned exclusively.
3. **`src/spine-transport/src/buffer.rs`** (Unix-only `MmapBuffer::from_file` line 569, `MmapMutBuffer::from_file` line 611) and **`src/spine-transport/src/rdma.rs`** (feature-gated `rdma` `IbVerbsRdma` / `IbVerbsBuffer` `Send` + `Sync` impls for hardware libibverbs handles):
   - `memmap2::Mmap::map` / `map_mut` are inherently `unsafe` due to OS external file truncation semantics; neither is reachable from `spine-core` or `spine-gateway`.
   - `IbVerbsRdma` / `IbVerbsBuffer` are behind the non-default `rdma` Cargo feature and wrap FFI libibverbs handles.
4. **`src/spine-go/spine.go`**:
   - Go cgo interop (`C.free(unsafe.Pointer(...))` and opaque `unsafe.Pointer` handle) matching `spine-ffi`'s C ABI.
