use anyhow::Result;
use spine_agent::{AgentClient, Compiler};

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();

    println!("╔══════════════════════════════════════════════════════════════╗");
    println!("║   SPINE: Autonomous Agentic Navigation Demo                   ║");
    println!("╚══════════════════════════════════════════════════════════════╝\n");

    println!("[INIT] Connecting to SPINE Browser...");
    let mut client = AgentClient::connect("127.0.0.1:8080").await?;

    println!();

    println!("[1] Compiling autonomous HLS program...\n");

    // This HLS program uses the 'navigate' and 'search' statements to ask for
    // actions from the browser runtime. It has no event handlers: progress is
    // recorded by assigning the `step` state, and `render` describes it.
    let hls_source = include_str!("hls/agent_autonomous_search_navigate.hls");

    let binary = Compiler::compile(hls_source)?;
    println!(
        "    ✓ Compilation successful ({} instructions)",
        binary.instructions.len()
    );

    println!("[2] Executing autonomous binary...");
    let response = client.execute_binary(binary).await?;

    // execute_binary returns serde_json::Value
    println!("\n[RESULT] Execution response: {}", response);
    if let Some(actions) = response.get("actions") {
        println!("    Actions requested by WASM: {}", actions);
    }
    if let Some(stats) = response.get("stats") {
        if let Some(count) = stats.get("instructions_executed") {
            println!("    Instructions executed: {}", count);
        }
    }

    println!("\n[DONE] Autonomous agent demo complete.");
    Ok(())
}
