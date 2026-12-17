# Workspace `unsafe` & FFI Audit (`src/`)

Date: 2026-12-17  
Scope: All 20 crates in the root workspace (`src/`), excluding `research/`.  
Tooling note: `cargo +nightly miri` was not installed in the local toolchain during this audit, so dynamic Miri verification was not executed locally. Every non-test `unsafe` site in `src/` was inspected manually by source audit, soundness bugs were fixed, and all unit/integration tests pass under `cargo clippy --workspace --all-targets -- -D warnings`.

## Summary of Findings & Fixes

| File | Finding | Disposition |
| --- | --- | --- |
| `src/spine-ffi/src/lib.rs` | `to_str` fabricated `&'static str` from transient caller `*const c_char` without being marked `unsafe fn`; `extern "C"` functions did not catch Rust panics across the FFI boundary (UB on unwind). | **Fixed**: Changed `to_str` to `unsafe fn to_str<'a>(ptr: *const c_char) -> Option<&'a str>` and wrapped every `extern "C"` entry point in `std::panic::catch_unwind(AssertUnwindSafe(...))` returning `NULL`/`-1` and setting `LAST_ERROR`. Added invalid-UTF-8 test. |
| `src/spine-stream/src/latent.rs` | Two `unsafe` raw-pointer casts (`slice::from_raw_parts` and `ptr::copy_nonoverlapping`) serialized/deserialized `f32` slices assuming host endianness and unchecked `dimensions * 4` multiplication. | **Eliminated (2 `unsafe` blocks removed)**: Replaced with safe `f32::to_le_bytes` / `Buf::get_f32_le` and `checked_mul(4)`. |
| `src/spine-transport/src/buffer.rs` | `RingBuffer::write(&self)` cast `&Box<[u8]>` to `*mut u8` without `UnsafeCell` (aliasing UB) and implemented `unsafe impl Sync` despite unsynchronized concurrent `&self` writes. | **Eliminated (4 `unsafe` blocks removed)**: Replaced with `parking_lot::Mutex<RingBufferInner>`, preserving the exact `&self` API with sound `Send + Sync` and zero `unsafe`. |
| `src/spine-transport/src/rdma.rs` | `LocalShmRdma` stored raw `(ptr, size)` pairs in `registry` (use-after-free if a registered `Arc<ShmRegBuffer>` was dropped) and omitted `+ remote_off` when copying to/from `remote_base`. | **Eliminated (2 `unsafe` blocks removed)**: Replaced raw pointers with `(base, Weak<ShmRegBuffer>)`, validated liveness via `Weak::upgrade`, fixed `remote_off` slicing, added `checked_add`, and used `copy_within` for self-overlapping buffers. |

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
