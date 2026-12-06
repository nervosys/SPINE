use serde_json::json;
use spine_agent::AgentClient;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    println!("Starting Knowledgeable Agent...");

    // 1. Connect to the SPINE Core
    let mut client = AgentClient::connect("127.0.0.1:8080").await?;
    println!("Connected to SPINE Core");

    // 2. Store some knowledge
    println!("Storing knowledge about SPINE...");
    client
        .store_knowledge(
            "spine_version",
            json!("0.1.0-alpha"),
            vec!["metadata".to_string(), "version".to_string()],
        )
        .await?;

    client
        .store_knowledge(
            "project_goal",
            json!("Build a high-performance browser engine for AI agents"),
            vec!["mission".to_string()],
        )
        .await?;

    // 3. Query knowledge
    println!("Querying knowledge...");
    let results = client.query_knowledge("SPINE", vec![], 10).await?;
    for res in results {
        println!("Found: {} = {}", res["key"], res["value"]);
    }

    // 4. Execute HLS with capabilities
    println!("Executing HLS with capabilities...");
    let script = include_str!("hls/knowledgeable_agent_capabilities.hls");

    let result = client.execute_hls(script).await?;
    println!("HLS Execution Result: {:?}", result.stats);

    println!("Agent task complete.");
    Ok(())
}
