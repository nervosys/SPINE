//! # HLS Script Executor
//!
//! Demonstrates compiling and executing HLS (SPINE Scripting)
//! programs through the SPINE agent API, including reactive state
//! management and WASM execution.
//!
//! The programs live in `examples/hls/` and are compiled by a test
//! (`tests/example_programs.rs`). An HLS program has no result value: a
//! bare expression is not a statement, and neither are `;` separators or
//! `else if`. What a program produces is its elements, actions and events,
//! which is what this example prints.
//!
//! The WebAssembly backend does not yet emit jump instructions, so in an
//! executed program both branches of an `if` run and a `while` body runs once.

use anyhow::Result;
use spine_agent::{AgentClient, Compiler};

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();

    let mut client = AgentClient::connect("127.0.0.1:8080").await?;

    // 1. Arithmetic on state
    println!("=== Arithmetic ===");
    let result = client
        .execute_hls(include_str!("hls/hls_executor_arithmetic.hls"))
        .await?;
    println!(
        "x * 2 assigned to `doubled`: {} element(s), {:?}",
        result.elements.len(),
        result.stats
    );

    // 2. Strings
    println!("\n=== String Operations ===");
    let result = client
        .execute_hls(include_str!("hls/hls_executor_strings.hls"))
        .await?;
    println!(
        "Strings shown as text: {} element(s), {:?}",
        result.elements.len(),
        result.stats
    );

    // 3. Conditional logic (statement form; `if` is not an expression)
    println!("\n=== Conditional Logic ===");
    let result = client
        .execute_hls(include_str!("hls/hls_executor_conditional.hls"))
        .await?;
    println!(
        "Grade program: {} element(s), {:?}",
        result.elements.len(),
        result.stats
    );

    // 4. Loop with accumulator
    println!("\n=== Loop ===");
    let result = client
        .execute_hls(include_str!("hls/hls_executor_loop.hls"))
        .await?;
    println!(
        "Sum program: {} element(s), {:?}",
        result.elements.len(),
        result.stats
    );

    // 5. Offline compilation to check syntax
    println!("\n=== Offline Compilation ===");
    match Compiler::compile(include_str!("hls/hls_executor_offline.hls")) {
        Ok(binary) => println!("Compiled to {} instructions", binary.instructions.len()),
        Err(e) => println!("Compile error: {}", e),
    }

    // 6. A program the grammar cannot parse to its end is refused.
    println!("\n=== Refused Program ===");
    match Compiler::compile(include_str!("hls/hls_executor_semicolon_invalid.hls")) {
        Ok(binary) => println!("Compiled to {} instructions", binary.instructions.len()),
        Err(e) => println!("Compile error (expected): {}", e),
    }

    Ok(())
}
