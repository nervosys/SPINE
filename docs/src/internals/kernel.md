# Kernel Primitives

`spine-kernel` provides ultra-low-level hardware primitives for maximum performance.

**Research.** The crate lives in the separate `research/` workspace (`research/spine-kernel`), not the root workspace, and nothing on the native wire uses it. Performance figures that earlier versions of this page quoted were removed: no recorded measurement backs them.

## SIMD Intrinsics

AVX2 (x86_64) and NEON (aarch64) accelerated operations:

```rust
use spine_kernel::simd::{dot_product_avx2, softmax_avx2, matvec_avx2};

let a = vec![1.0f32; 256];
let b = vec![2.0f32; 256];
let dot = dot_product_avx2(&a, &b);
```

## Custom Allocators

### Bump Allocator

```rust
use spine_kernel::alloc::BumpAllocator;

let mut bump = BumpAllocator::new(4096);
let ptr = bump.alloc(64);
bump.reset();               // Free everything at once
```

### Slab Allocator

Fixed-size object pools for zero-fragmentation allocation.

### Arena Allocator

Region-based allocation with batch deallocation.

## Lock-Free Atomics

### SPSC Ring Buffer

```rust
use spine_kernel::ring::SpscRing;

let (mut tx, mut rx) = SpscRing::<u64>::new(1024);
tx.push(42);
let val = rx.pop();
```

### SeqLock

Read-optimized lock for rarely-written data.

## RDTSC Timing

Cycle-counter timing:

```rust
use spine_kernel::timing::rdtsc;

let start = rdtsc();
// ... work ...
let cycles = rdtsc() - start;
```
