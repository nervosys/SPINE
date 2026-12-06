//! Which actions of an `execute_binary` program the daemon performs.
//!
//! A program's actions are returned to the client as a list (`actions`), and
//! the response has no place to say that one was not carried out, so an action
//! the daemon cannot perform is refused with the whole program, before any
//! action runs, the way an undeclared capability is. The refusal is
//! `action_unsupported`, not `execution_failed`: the program ran, the daemon
//! just does not perform what it asked for. Pure, so the daemon (a
//! binary) and the tests share one definition.
//!
//! Performed in every build: `navigate` (outbound fetch, needs `network`) and
//! `store_knowledge` (needs `storage`). `search` is performed only with the
//! `research` feature, which broadcasts it to cluster peers. `query_knowledge`
//! and `reason` are performed in no build: the daemon only logged them.

use spine_wasm::WasmAction;

/// The name of `action` when this daemon does not perform it, `None` when it
/// does. `research` is whether the daemon was built with the `research`
/// feature.
pub fn unsupported_action(action: &WasmAction, research: bool) -> Option<&'static str> {
    match action {
        WasmAction::Navigate(_) | WasmAction::StoreKnowledge { .. } => None,
        WasmAction::Search(_) => (!research).then_some("search"),
        WasmAction::QueryKnowledge { .. } => Some("query_knowledge"),
        WasmAction::Reason(_) => Some("reason"),
    }
}

/// The first declared capability that lets a program act beyond computing, or
/// `None` for a program that declares only pure computation (and `memory`,
/// the session's own state variables).
///
/// A node in authority mode `required` refuses a program that declares one of
/// these (`docs/spec/03-authority.md`, "What is mediated"): an invocation names
/// exactly one resource, here `node/binaries`, and `network` makes the node
/// fetch URLs (`node/outbound`, irreversible), `storage` writes the knowledge
/// store (`node/knowledge`) and `search` broadcasts to cluster peers. The
/// daemon already refuses an action whose capability was not declared, so a
/// program that declares none of them cannot carry out any of these actions.
pub fn capability_beyond_computation(capabilities: &[String]) -> Option<&str> {
    capabilities
        .iter()
        .map(String::as_str)
        .find(|capability| matches!(*capability, "network" | "storage" | "search"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pure_computation_and_memory_pass_authority() {
        let caps =
            |names: &[&str]| -> Vec<String> { names.iter().map(|n| n.to_string()).collect() };
        assert_eq!(capability_beyond_computation(&[]), None);
        assert_eq!(capability_beyond_computation(&caps(&["memory"])), None);
        assert_eq!(
            capability_beyond_computation(&caps(&["memory", "network"])),
            Some("network")
        );
        assert_eq!(
            capability_beyond_computation(&caps(&["storage"])),
            Some("storage")
        );
        assert_eq!(
            capability_beyond_computation(&caps(&["search", "memory"])),
            Some("search")
        );
        // An unknown capability is not this function's to judge: the daemon
        // refuses it as `capability_denied` for every caller.
        assert_eq!(capability_beyond_computation(&caps(&["fly"])), None);
    }

    #[test]
    fn navigate_and_store_knowledge_are_always_performed() {
        let navigate = WasmAction::Navigate("http://example.test".into());
        let store = WasmAction::StoreKnowledge {
            key: "k".into(),
            value: serde_json::json!(1),
            tags: Vec::new(),
        };
        for research in [false, true] {
            assert_eq!(unsupported_action(&navigate, research), None);
            assert_eq!(unsupported_action(&store, research), None);
        }
    }

    #[test]
    fn search_is_performed_only_in_a_research_build() {
        let search = WasmAction::Search("q".into());
        assert_eq!(unsupported_action(&search, false), Some("search"));
        assert_eq!(unsupported_action(&search, true), None);
    }

    #[test]
    fn query_knowledge_and_reason_are_performed_in_no_build() {
        let query = WasmAction::QueryKnowledge {
            query: "q".into(),
            tags: Vec::new(),
            limit: 1,
        };
        let reason = WasmAction::Reason("why".into());
        for research in [false, true] {
            assert_eq!(
                unsupported_action(&query, research),
                Some("query_knowledge")
            );
            assert_eq!(unsupported_action(&reason, research), Some("reason"));
        }
    }
}
