//! The HLS programs the examples embed (`examples/hls/*.hls`) compile and
//! type-check under the grammar `spine-compiler` implements. The examples
//! were once written in syntax the grammar never had, and compiled only to
//! the prefix that parsed; nothing ran them to notice.
//!
//! A program added to `examples/hls/` is listed here, in `VALID` or, if it is
//! kept bad on purpose, in `INVALID` (its file name ends in `_invalid.hls`).

use spine_compiler::Compiler;

const VALID: &[(&str, &str)] = &[
    (
        "agent_autonomous_search_navigate.hls",
        include_str!("../examples/hls/agent_autonomous_search_navigate.hls"),
    ),
    ("events.hls", include_str!("../examples/hls/events.hls")),
    (
        "hls_executor_arithmetic.hls",
        include_str!("../examples/hls/hls_executor_arithmetic.hls"),
    ),
    (
        "hls_executor_conditional.hls",
        include_str!("../examples/hls/hls_executor_conditional.hls"),
    ),
    (
        "hls_executor_loop.hls",
        include_str!("../examples/hls/hls_executor_loop.hls"),
    ),
    (
        "hls_executor_offline.hls",
        include_str!("../examples/hls/hls_executor_offline.hls"),
    ),
    (
        "hls_executor_strings.hls",
        include_str!("../examples/hls/hls_executor_strings.hls"),
    ),
    (
        "knowledgeable_agent_capabilities.hls",
        include_str!("../examples/hls/knowledgeable_agent_capabilities.hls"),
    ),
    (
        "llm_workflow_demo_report.hls",
        include_str!("../examples/hls/llm_workflow_demo_report.hls"),
    ),
    ("objects.hls", include_str!("../examples/hls/objects.hls")),
    (
        "offline_demo_dashboard.hls",
        include_str!("../examples/hls/offline_demo_dashboard.hls"),
    ),
    (
        "research_swarm_summary.hls",
        include_str!("../examples/hls/research_swarm_summary.hls"),
    ),
    (
        "simple_agent_counter.hls",
        include_str!("../examples/hls/simple_agent_counter.hls"),
    ),
];

const INVALID: &[(&str, &str)] = &[(
    "hls_executor_semicolon_invalid.hls",
    include_str!("../examples/hls/hls_executor_semicolon_invalid.hls"),
)];

#[test]
fn example_programs_compile_and_type_check() {
    for (name, source) in VALID {
        if let Err(e) = Compiler::compile(source) {
            panic!("examples/hls/{name} does not compile: {e}");
        }
        if let Err(e) = Compiler::type_check(source) {
            panic!(
                "examples/hls/{name} does not type-check: {}",
                e.format_all(source)
            );
        }
    }
}

#[test]
fn invalid_example_programs_are_refused() {
    for (name, source) in INVALID {
        assert!(
            Compiler::compile(source).is_err(),
            "examples/hls/{name} is meant to be refused but compiled"
        );
    }
}
