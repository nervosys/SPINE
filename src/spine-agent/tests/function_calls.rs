//! HLS programs, compiled by `spine-compiler` and run by `spine-wasm`: calls
//! carry their arguments and their result, and `render` runs after the top
//! level. The two crates are tested apart elsewhere, with hand-built
//! instruction lists on one side and instruction vectors on the other; these
//! tests are the join.
//!
//! What a run exposes is the `elements` of the result. The compiler does not
//! link a `text` node to the element around it (`parent_id` stays `None`), so
//! the tests read the text nodes in order and do not assert a parent. A number
//! is shown as the JSON text of an `f64`, which is `5.0`, so they parse it.

use spine_compiler::Compiler;
use spine_wasm::{WasmExecutionResult, WasmRuntime};

fn run(source: &str) -> WasmExecutionResult {
    let binary = Compiler::compile(source).unwrap_or_else(|e| panic!("does not compile: {e}"));
    WasmRuntime::new()
        .expect("runtime")
        .execute(&binary)
        .unwrap_or_else(|e| panic!("does not run: {e:#}"))
}

fn tags(result: &WasmExecutionResult) -> Vec<&str> {
    result.elements.iter().map(|e| e.tag.as_str()).collect()
}

/// The content of each `text` node, in the order they were made.
fn texts(result: &WasmExecutionResult) -> Vec<&str> {
    result
        .elements
        .iter()
        .filter(|e| e.tag == "text")
        .map(|e| e.attributes["content"].as_str())
        .collect()
}

fn numbers(result: &WasmExecutionResult) -> Vec<f64> {
    texts(result)
        .iter()
        .map(|t| {
            t.parse::<f64>()
                .unwrap_or_else(|_| panic!("{t:?} is not a number"))
        })
        .collect()
}

#[test]
fn a_function_with_a_parameter_changes_state_and_render_shows_it() {
    let result = run("state n = 0
fn inc(by) {
  n = n + by
}
inc(2)
inc(3)
fn render() {
  element Root {
    text n
  }
}
");
    assert_eq!(tags(&result), ["Root", "text"]);
    assert_eq!(numbers(&result), [5.0]);
}

#[test]
fn render_runs_after_the_top_level_even_when_it_is_defined_first() {
    let result = run("state n = 1
fn render() {
  element Root {
    text n
  }
}
n = 2
");
    assert_eq!(numbers(&result), [2.0]);
}

#[test]
fn a_program_without_render_makes_only_what_the_top_level_makes() {
    let result = run("state n = 4
fn unused() {
  element Never {}
}
element Root {
  text n
}
");
    assert_eq!(tags(&result), ["Root", "text"]);
    assert_eq!(numbers(&result), [4.0]);
}

#[test]
fn a_call_expression_gives_the_result_and_a_call_statement_leaves_nothing() {
    // `scale` has a `return` and three statements, so the optimiser leaves
    // both calls as calls.
    let result = run("state out = 0
fn scale(x, factor) {
  let scaled = x * factor
  let ignored = 0
  return scaled
}
out = scale(6, 7)
scale(1, 1)
fn render() {
  element Root {
    text out
  }
}
");
    assert_eq!(numbers(&result), [42.0]);
}

#[test]
fn arguments_are_given_to_the_parameters_in_order() {
    let result = run("state out = 0
fn minus(a, b) {
  let d = a - b
  let ignored = 0
  return d
}
out = minus(10, 4)
fn render() {
  element Root {
    text out
  }
}
");
    assert_eq!(numbers(&result), [6.0]);
}

#[test]
fn a_call_before_the_definition_runs() {
    let result = run("state out = 0
out = later(5)
fn later(x) {
  let y = x + 1
  return y
}
fn render() {
  element Root {
    text out
  }
}
");
    assert_eq!(numbers(&result), [6.0]);
}

#[test]
fn a_function_without_return_gives_null() {
    let result = run("state out = 1
fn nothing() {
  let a = 1
}
out = nothing()
fn render() {
  element Root {
    text out
  }
}
");
    assert_eq!(texts(&result), ["null"]);
}

fn branch(n: u32) -> String {
    format!(
        "state n = {n}
state r = \"none\"
if n > 2 {{
  r = \"big\"
}} else {{
  r = \"small\"
}}
fn render() {{
  element Root {{
    text r
  }}
}}
"
    )
}

#[test]
fn if_else_runs_one_branch() {
    assert_eq!(texts(&run(&branch(3))), ["big"]);
    assert_eq!(texts(&run(&branch(1))), ["small"]);
}

#[test]
fn a_while_loop_counts_to_five() {
    let result = run("state i = 0
while i < 5 {
  i = i + 1
}
fn render() {
  element Root {
    text i
  }
}
");
    assert_eq!(numbers(&result), [5.0]);
}

#[test]
fn a_recursive_function_terminates() {
    let result = run("state n = 5
state calls = 0
fn countdown() {
  if n > 0 {
    n = n - 1
    calls = calls + 1
    countdown()
  }
}
countdown()
fn render() {
  element Root {
    text calls
    text n
  }
}
");
    assert_eq!(numbers(&result), [5.0, 0.0]);
}

/// Variables are global and a parameter is a variable: a recursive call
/// overwrites the parameter of the call that made it. `f` has four
/// statements, so it is not inlined (an inlined call substitutes the
/// argument, which does not show this). With scopes the last `seen = k` would
/// be the outermost call's, `seen = 2`; here every `k` read after a call
/// returns is the innermost one, 0. This test records the limit; it is not a
/// promise. If parameters ever get scopes, the right answer is 2.
#[test]
fn recursion_overwrites_the_parameters_of_the_caller() {
    let result = run("state seen = 99
fn f(k) {
  if k > 0 {
    f(k - 1)
  }
  seen = k
  let pad_a = 0
  let pad_b = 0
}
f(2)
fn render() {
  element Root {
    text seen
  }
}
");
    assert_eq!(numbers(&result), [0.0]);
}

/// Every program in `examples/hls` that is not kept invalid on purpose
/// (`example_programs.rs` lists them) runs to its end.
#[test]
fn the_example_programs_execute() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/hls");
    let mut names: Vec<_> = std::fs::read_dir(&dir)
        .expect("examples/hls")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "hls"))
        .filter(|path| !path.to_string_lossy().ends_with("_invalid.hls"))
        .collect();
    names.sort();
    assert!(names.len() >= 11, "found {names:?}");
    let runtime = WasmRuntime::new().expect("runtime");
    for path in names {
        let source = std::fs::read_to_string(&path).expect("read");
        let binary = Compiler::compile(&source)
            .unwrap_or_else(|e| panic!("{} does not compile: {e}", path.display()));
        runtime
            .execute(&binary)
            .unwrap_or_else(|e| panic!("{} does not run: {e:#}", path.display()));
    }
}

/// `render` of the autonomous-search example reads `step`, which the top
/// level sets after the definition: it shows the final state.
#[test]
fn the_search_example_renders_the_state_the_top_level_ends_in() {
    let source = include_str!("../examples/hls/agent_autonomous_search_navigate.hls");
    let result = run(source);
    let tags = tags(&result);
    assert!(tags.contains(&"Dashboard"), "{tags:?}");
    assert!(tags.contains(&"Results"), "{tags:?}");
    assert!(!tags.contains(&"Action"), "{tags:?}");
}
