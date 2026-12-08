//! HLS programs, compiled by `spine-compiler` and run by `spine-wasm`: calls
//! carry their arguments and their result, and `render` runs after the top
//! level. The two crates are tested apart elsewhere, with hand-built
//! instruction lists on one side and instruction vectors on the other; these
//! tests are the join.
//!
//! What a run exposes is the `elements` of the result. A `text` node inside an
//! element has that element as its `parent_id`; one outside every element has
//! none. A number is shown as the JSON text of an `f64`, which is `5.0`, so
//! the tests parse it (the built-in `str` prints it as `5`).

use spine_compiler::Compiler;
use spine_wasm::{WasmAction, WasmEvent, WasmExecutionResult, WasmRuntime};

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

/// The parameter of a call is local to it: a recursive call does not
/// overwrite the parameter of the call that made it. `f` has four
/// statements, so it is not inlined. Each `k` read after a call returns is
/// the caller's own, so the last `seen = k` is the outermost call's, 2. (When
/// variables were all global this test pinned the limit and the answer was
/// 0, the innermost `k`.)
#[test]
fn recursion_keeps_the_parameters_of_the_caller() {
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
    assert_eq!(numbers(&result), [2.0]);
}

/// A recursive function with a return value: the multiplication reads its own
/// `n` after the recursive call has come back.
#[test]
fn a_recursive_factorial_gives_the_right_number() {
    let result = run("fn fact(n) {
  if n <= 1 {
    return 1
  }
  return n * fact(n - 1)
}
fn render() {
  element Root {
    text fact(5)
  }
}
");
    assert_eq!(numbers(&result), [120.0]);
}

#[test]
fn a_doubly_recursive_fibonacci_gives_the_right_number() {
    let result = run("fn fib(n) {
  if n < 2 {
    return n
  }
  return fib(n - 1) + fib(n - 2)
}
fn render() {
  element Root {
    text fib(8)
  }
}
");
    assert_eq!(numbers(&result), [21.0]);
}

/// A `let` in a function is local: it does not change a global of the same
/// name, and an assignment to it afterwards stays in the function too.
#[test]
fn a_let_in_a_function_does_not_change_a_global_of_the_same_name() {
    let result = run("let x = 1
fn f() {
  let x = 5
  x = x + 1
}
f()
fn render() {
  element Root {
    text x
  }
}
");
    assert_eq!(numbers(&result), [1.0]);
}

/// An assignment to a name the function does not declare is the global's.
#[test]
fn an_assignment_to_a_name_that_is_not_local_changes_the_global() {
    let result = run("state count = 0
fn bump() {
  let step = 1
  count = count + step
}
bump()
bump()
fn render() {
  element Root {
    text count
  }
}
");
    assert_eq!(numbers(&result), [2.0]);
}

/// A parameter shadows a global of the same name, and writing it does not
/// write the global.
#[test]
fn a_parameter_shadows_a_global() {
    let result = run("let v = 10
fn bump(v) {
  v = v + 1
  return v
}
let r = bump(1)
fn render() {
  element Root {
    text v
    text r
  }
}
");
    assert_eq!(numbers(&result), [10.0, 2.0]);
}

/// A `for` variable inside a function does not leak into the global of the
/// same name.
#[test]
fn a_for_variable_in_a_function_does_not_leak() {
    let result = run("let i = 100
fn f() {
  for i in [1, 2] {
    let seen = i
  }
}
f()
fn render() {
  element Root {
    text i
  }
}
");
    assert_eq!(numbers(&result), [100.0]);
}

/// A local that was never assigned is null, not an error: the `let` is in a
/// branch that does not run.
#[test]
fn a_local_read_before_it_is_assigned_is_null() {
    let result = run("fn f(flag) {
  if flag {
    let m = 1
  }
  return m
}
let r = f(false)
fn render() {
  element Root {
    text r
  }
}
");
    assert_eq!(texts(&result), ["null"]);
}

/// Two functions with a local of the same name do not see each other's, even
/// when one calls the other.
#[test]
fn two_functions_with_the_same_local_name_do_not_interfere() {
    let result = run("fn a() {
  let t = 1
  return t
}
fn b() {
  let t = 2
  let u = a()
  return t * 10 + u
}
let r = b()
fn render() {
  element Root {
    text r
  }
}
");
    assert_eq!(numbers(&result), [21.0]);
}

/// A function nested in another sees only its own locals and the globals.
#[test]
fn a_nested_function_does_not_see_the_locals_of_the_function_around_it() {
    let result = run("let v = 7
fn outer() {
  let v = 1
  fn inner() {
    return v
  }
  return inner()
}
let r = outer()
fn render() {
  element Root {
    text r
  }
}
");
    assert_eq!(numbers(&result), [7.0]);
}

/// `render` has locals of its own, which are not globals.
#[test]
fn render_with_a_let() {
    let result = run("fn render() {
  let label = \"hi\"
  element Root {
    text label
  }
}
");
    assert_eq!(texts(&result), ["hi"]);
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
    assert!(names.len() >= 12, "found {names:?}");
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

/// The program rendered: one `text` of `expr` inside `Root`, after `setup`.
fn show(setup: &str, expr: &str) -> WasmExecutionResult {
    run(&format!(
        "{setup}
fn render() {{
  element Root {{
    text {expr}
  }}
}}
"
    ))
}

fn compile_error(source: &str) -> String {
    Compiler::compile(source)
        .err()
        .unwrap_or_else(|| panic!("should not compile: {source}"))
        .to_string()
}

#[test]
fn str_and_len_count_characters_and_print_whole_numbers() {
    let result = show("state s = str(len(\"héllo\"))", "s");
    assert_eq!(texts(&result), ["5"]);
}

#[test]
fn list_and_len() {
    let result = show("state n = len([10, 20, 30])\nstate s = str(n)", "s");
    assert_eq!(texts(&result), ["3"]);
    let result = show("", "str([\"x\", 2])");
    assert_eq!(texts(&result), ["[\"x\",2.0]"]);
}

#[test]
fn an_object_keeps_its_pairs_and_num_parses_text() {
    let result = show(
        "state o = object(\"a\", 1, \"b\", \"two\")\nstate n = len(o)\nstate t = str(o)",
        "t",
    );
    assert_eq!(texts(&result), ["{\"a\":1.0,\"b\":\"two\"}"]);
    let result = show("state n = num(\"41.5\") + 1", "str(n)");
    assert_eq!(texts(&result), ["42.5"]);
    let result = show("state n = num(\"abc\")", "n");
    assert_eq!(texts(&result), ["null"]);
}

#[test]
fn two_thousand_print_statements_do_not_hit_the_stack_cap() {
    let result = run("state i = 0
while i < 2000 {
  print(\"x\")
  i = i + 1
}
fn render() {
  element Root {
    text i
  }
}
");
    assert_eq!(numbers(&result), [2000.0]);
}

#[test]
fn a_text_node_belongs_to_the_element_that_holds_it() {
    let result = run("element Root {
  text \"hi\"
}
");
    assert_eq!(tags(&result), ["Root", "text"]);
    assert_eq!(result.elements[0].parent_id, None);
    assert_eq!(result.elements[1].parent_id, Some(result.elements[0].id));
    assert_eq!(texts(&result), ["hi"]);
}

#[test]
fn text_nodes_attach_to_the_innermost_element_and_a_top_level_one_to_none() {
    let result = run("text \"free\"
element Outer {
  element Inner {
    text \"in\"
  }
  text \"out\"
}
");
    assert_eq!(tags(&result), ["text", "Outer", "Inner", "text", "text"]);
    let outer = result.elements[1].id;
    let inner = result.elements[2].id;
    assert_eq!(result.elements[0].parent_id, None);
    assert_eq!(result.elements[2].parent_id, Some(outer));
    assert_eq!(result.elements[3].parent_id, Some(inner));
    assert_eq!(result.elements[4].parent_id, Some(outer));
    assert_eq!(texts(&result), ["free", "in", "out"]);
}

#[test]
fn modulo_folded_and_at_run_time() {
    // Both operands are literals: folded by the compiler, no `Mod` is left.
    let source = "element Root {\n  text 7 % 3\n}\n";
    let binary = Compiler::compile(source).expect("compiles");
    assert!(!format!("{:?}", binary.instructions).contains("Mod"));
    assert_eq!(numbers(&run(source)), [1.0]);

    // Through state variables: the backend computes it.
    let result = show("state a = 7\nstate b = 3\nstate r = a % b", "r");
    assert_eq!(numbers(&result), [1.0]);
    let binary = Compiler::compile("state a = 7\nstate b = 3\nstate r = a % b").unwrap();
    assert!(format!("{:?}", binary.instructions).contains("Mod"));
}

#[test]
fn a_zero_divisor_gives_null_folded_or_not() {
    for expr in ["7 % 0", "7 / 0"] {
        assert_eq!(texts(&show("", expr)), ["null"], "{expr}");
    }
    for op in ["%", "/"] {
        let result = show(&format!("state z = 0\nstate r = 7 {op} z"), "r");
        assert_eq!(texts(&result), ["null"], "{op}");
    }
}

#[test]
fn a_for_over_a_list_that_is_not_a_literal_does_not_compile() {
    let msg = compile_error("let xs = [1, 2]\nfor x in xs {\n  element e {}\n}\n");
    assert!(msg.contains("not a literal is not supported"), "{msg}");
    let msg = compile_error("element Root {\n  for x in len(\"ab\") {\n    text x\n  }\n}\n");
    assert!(msg.contains("is not supported"), "{msg}");
    // A literal list still unrolls.
    let result = run("for x in [1, 2] {\n  element e {}\n}\n");
    assert_eq!(tags(&result), ["e", "e"]);
}

#[test]
fn assignment_to_an_access_does_not_parse() {
    // Values are immutable: an access cannot be assigned to.
    for source in ["let o = {a: 1}\no.a = 2", "let xs = [1]\nxs[0] = 2"] {
        compile_error(source);
    }
}

#[test]
fn an_object_literal_property_is_read_and_rendered_as_text() {
    let setup = "let user = {name: \"Ada\", \"home town\": \"London\", age: 36}";
    assert_eq!(texts(&show(setup, "user.name")), ["Ada"]);
    assert_eq!(texts(&show(setup, "user[\"home town\"]")), ["London"]);
    assert_eq!(numbers(&show(setup, "user.age")), [36.0]);
    assert_eq!(texts(&show(setup, "str(user.age)")), ["36"]);
    assert_eq!(texts(&show(setup, "user.name + \"!\"")), ["Ada!"]);
    assert_eq!(
        texts(&show(setup, "str({a: 1, b: \"x\"})")),
        ["{\"a\":1.0,\"b\":\"x\"}"]
    );
    // The empty object, a trailing comma, a newline inside, a repeated key.
    assert_eq!(texts(&show("", "str({})")), ["{}"]);
    assert_eq!(
        numbers(&show("let o = {\n  a: 1,\n  a: 2,\n}", "o.a")),
        [2.0]
    );
}

#[test]
fn nested_objects_and_access_chains() {
    let setup = "let c = {a: {b: {c: \"deep\"}}, l: [10, 20, {k: \"in list\"}]}";
    assert_eq!(texts(&show(setup, "c.a.b.c")), ["deep"]);
    assert_eq!(texts(&show(setup, "c.l[2].k")), ["in list"]);
    assert_eq!(numbers(&show(setup, "c.l[1]")), [20.0]);
    assert_eq!(texts(&show("", "{a: {b: \"x\"}}.a.b")), ["x"]);
    assert_eq!(numbers(&show("", "[1, 2][0]")), [1.0]);
    assert_eq!(numbers(&show("let i = 1", "[10, 20][i]")), [20.0]);
}

#[test]
fn a_list_with_values_that_are_not_constants_runs() {
    let setup = "let n = 3\nlet xs = [n, n + 1, str(n)]";
    assert_eq!(numbers(&show(setup, "xs[1]")), [4.0]);
    assert_eq!(texts(&show(setup, "xs[2]")), ["3"]);
    assert_eq!(numbers(&show(setup, "len(xs)")), [3.0]);
}

#[test]
fn a_list_of_objects_is_indexed_then_read() {
    let setup = "let rows = [{name: \"x\", n: 1}, {name: \"y\", n: 2}]";
    assert_eq!(texts(&show(setup, "rows[1].name")), ["y"]);
    assert_eq!(numbers(&show(setup, "rows[0].n + rows[1].n")), [3.0]);
}

#[test]
fn a_missing_key_or_a_bad_index_is_null_and_does_not_crash() {
    let setup = "let o = {a: 1}\nlet xs = [1, 2]";
    for expr in [
        "o.zz",
        "o.zz.yy",
        "o[0]",
        "xs[5]",
        "xs[-1]",
        "xs[0.5]",
        "xs[\"a\"]",
        "xs.a",
        "o.a.b",
        "o.a[0]",
        "\"abc\"[3]",
        "\"abc\"[-1]",
        "\"abc\".len",
        "[][0]",
        "{}.a",
    ] {
        assert_eq!(texts(&show(setup, expr)), ["null"], "{expr}");
    }
}

#[test]
fn a_string_is_indexed_by_character() {
    let setup = "let s = \"h\u{e9}llo\"";
    assert_eq!(texts(&show(setup, "s[0]")), ["h"]);
    assert_eq!(texts(&show(setup, "s[1]")), ["\u{e9}"]);
    assert_eq!(texts(&show(setup, "s[4]")), ["o"]);
    assert_eq!(texts(&show(setup, "s[5]")), ["null"]);
}

#[test]
fn a_function_returns_an_object_and_the_caller_reads_a_property() {
    // `make` has two statements, so it is a real call; `mk` is one return and
    // is inlined, with its parameter replaced inside the literal.
    let setup = "fn make(n) {
  let o = {id: n, label: \"item\"}
  return o
}
fn mk(n) {
  return {id: n, twice: n * 2}
}
let r = make(7)";
    assert_eq!(numbers(&show(setup, "r.id")), [7.0]);
    assert_eq!(texts(&show(setup, "r.label")), ["item"]);
    assert_eq!(numbers(&show(setup, "make(8).id")), [8.0]);
    assert_eq!(numbers(&show(setup, "mk(9).id")), [9.0]);
    assert_eq!(numbers(&show(setup, "mk(9).twice")), [18.0]);
}

#[test]
fn an_object_literal_in_a_function_can_hold_a_local_and_a_parameter() {
    let setup = "fn build(p) {
  let l = p + 1
  for i in [10, 20] {
    l = l + i
  }
  return {param: p, local: l, sum: p + l, again: {p: p}.p}
}
let r = build(4)";
    assert_eq!(numbers(&show(setup, "r.param")), [4.0]);
    assert_eq!(numbers(&show(setup, "r.local")), [35.0]);
    assert_eq!(numbers(&show(setup, "r.sum")), [39.0]);
    assert_eq!(numbers(&show(setup, "r.again")), [4.0]);
    // A recursive call keeps its own parameter inside the object.
    let setup = "fn depth(n) {
  if n <= 0 {
    return {n: 0}
  }
  let inner = depth(n - 1)
  return {n: n, below: inner}
}
let d = depth(3)";
    assert_eq!(numbers(&show(setup, "d.n")), [3.0]);
    assert_eq!(numbers(&show(setup, "d.below.below.n")), [1.0]);
    assert_eq!(numbers(&show(setup, "d.below.below.below.n")), [0.0]);
}

#[test]
fn a_user_function_named_get_or_object_does_not_change_literals_or_access() {
    let setup = "fn get(a, b) {
  let z = 0
  return z
}
fn object(a) {
  let z = 0
  return z
}
let o = {a: 5}";
    assert_eq!(numbers(&show(setup, "o.a")), [5.0]);
    assert_eq!(numbers(&show(setup, "[6][0]")), [6.0]);
}

#[test]
fn an_access_is_a_condition_and_a_loop_bound_in_statements() {
    let result = run("let o = {a: 1, list: [1, 2]}
if o.a == 1 {
  element Yes {}
}
if o.list[1] == 3 {
  element No {}
}
state i = 0
while i < o.list[1] {
  element Tick {}
  i = i + 1
}
");
    assert_eq!(tags(&result), ["Yes", "Tick", "Tick"]);
}

#[test]
fn an_object_literal_of_the_most_pairs_runs_and_one_more_does_not_compile() {
    let pairs = |n: usize| -> String {
        (0..n)
            .map(|i| format!("k{i}: {i}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let most = spine_compiler::MAX_OBJECT_PAIRS;
    let setup = format!("let o = {{{}}}", pairs(most));
    assert_eq!(
        numbers(&show(&setup, &format!("o.k{}", most - 1))),
        [(most - 1) as f64]
    );
    assert_eq!(numbers(&show(&setup, "o.k0")), [0.0]);
    let msg = compile_error(&format!("let o = {{{}}}", pairs(most + 1)));
    assert!(msg.contains("exceeds limit"), "{msg}");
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

/// `row` has a `return`, so it is a real call each time (a small body without
/// one is inlined, which would give each copy its own compile-time id and hide
/// what this tests). The element and the text inside it are compiled once and
/// defined three times: each definition has its own id, and each text is
/// attached to the row that was made with it.
#[test]
fn an_element_made_by_a_function_called_three_times_has_three_ids() {
    let result = run("fn row(label) {
  element Row {
    text label
  }
  return 0
}
row(\"a\")
row(\"b\")
row(\"c\")
");
    assert_eq!(tags(&result), ["Row", "text", "Row", "text", "Row", "text"]);
    assert_eq!(texts(&result), ["a", "b", "c"]);
    let mut ids: Vec<u32> = result.elements.iter().map(|e| e.id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 6, "every element has its own id");
    for pair in result.elements.chunks(2) {
        let (row, text) = (&pair[0], &pair[1]);
        assert_eq!(row.tag, "Row");
        assert_eq!(row.parent_id, None);
        assert_eq!(text.parent_id, Some(row.id));
    }
}

#[test]
fn a_string_state_is_built_with_plus_and_str() {
    let result = run("state s = \"a\" + str(1) + \"b\"
fn render() {
  element Root {
    text s
  }
}
");
    assert_eq!(texts(&result), ["a1b"]);
}

fn chain(n: u32) -> String {
    format!(
        "state n = {n}
state r = \"none\"
if n > 2 {{
  r = \"big\"
}} else if n > 1 {{
  r = \"mid\"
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
fn if_else_if_else_picks_the_middle_branch() {
    assert_eq!(texts(&run(&chain(3))), ["big"]);
    assert_eq!(texts(&run(&chain(2))), ["mid"]);
    assert_eq!(texts(&run(&chain(1))), ["small"]);
}

/// `s = s + s` in a loop would be terabytes after 40 rounds: the run stops in
/// the host's size budget.
#[test]
fn doubling_a_string_in_a_loop_ends_in_the_size_budget() {
    let binary = Compiler::compile(
        "state s = \"a\"
state i = 0
while i < 40 {
  s = s + s
  i = i + 1
}
",
    )
    .expect("compiles");
    let err = WasmRuntime::new()
        .expect("runtime")
        .execute(&binary)
        .expect_err("the loop must not run to the end");
    assert!(format!("{err:#}").contains("MAX_VALUE_BYTES"), "{err:#}");
}

#[test]
fn a_sum_of_two_untyped_parameters_is_a_string_when_they_are() {
    // `join` has a `return`, so it is a real call and not inlined.
    let result = run("fn join(a, b) {\n  let t = a\n  return t + b\n}\nstate s = join(\"x\", \"y\") + \"z\"\nfn render() {\n  element Root {\n    text s\n  }\n}\n");
    assert_eq!(texts(&result), ["xyz"]);
}

// ---- keyword-prefixed identifiers ---------------------------------------------

#[test]
fn a_variable_may_start_with_true_or_false() {
    let setup = "let trueish = 5\nlet false_count = 6\nstate falsey = 7";
    assert_eq!(numbers(&show(setup, "trueish")), [5.0]);
    assert_eq!(numbers(&show(setup, "false_count")), [6.0]);
    assert_eq!(numbers(&show(setup, "falsey")), [7.0]);
    assert_eq!(numbers(&show(setup, "trueish + false_count")), [11.0]);
    // As a local of a function, and next to the real booleans.
    let setup = "fn f() {\n  let true_value = 3\n  return true_value\n}\nlet r = f()";
    assert_eq!(numbers(&show(setup, "r")), [3.0]);
    assert_eq!(texts(&show("", "str(true)")), ["true"]);
    assert_eq!(texts(&show("", "str(false)")), ["false"]);
}

#[test]
fn a_variable_may_start_with_any_keyword() {
    let setup = "let letter = 1
letter = letter + 1
let iffy = 2
let returned = 3
let inner = 4
let forest = 5
let texture = 6
let elsewhere = 7
if elsewhere == 7 {
  elsewhere = 8
}
elsewhere = elsewhere + 1";
    assert_eq!(
        numbers(&show(
            setup,
            "letter + iffy + returned + inner + forest + texture"
        )),
        [22.0]
    );
    assert_eq!(numbers(&show(setup, "elsewhere")), [9.0]);
}

// ---- list and object literals over the host's argument cap ---------------------

/// `n` items that are not constants, so nothing can fold them into one value.
fn list_items(n: usize) -> String {
    (0..n)
        .map(|i| format!("k + {i}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[test]
fn the_compiler_and_the_host_agree_on_the_argument_cap() {
    assert_eq!(
        spine_wasm::MAX_CALL_ARGS,
        spine_compiler::MAX_HOST_CALL_ARGS
    );
}

#[test]
fn a_list_literal_longer_than_the_host_argument_cap_runs() {
    for n in [31usize, 32, 33, 64, 65, 100, 200] {
        let setup = format!("state k = 1000\nlet xs = [{}]", list_items(n));
        assert_eq!(numbers(&show(&setup, "len(xs)")), [n as f64], "{n}");
        for i in [0, 1, 31, 32, 63, 64, 65, n - 1] {
            if i < n {
                assert_eq!(
                    numbers(&show(&setup, &format!("xs[{i}]"))),
                    [1000.0 + i as f64],
                    "n {n}, item {i}"
                );
            }
        }
        assert_eq!(
            texts(&show(&setup, &format!("str(xs[{n}])"))),
            ["null"],
            "{n}"
        );
    }
    // In an argument, and as the item of another list.
    let setup = "state k = 1";
    assert_eq!(
        numbers(&show(setup, &format!("len([{}])", list_items(70)))),
        [70.0]
    );
    assert_eq!(
        numbers(&show(
            setup,
            &format!("len([[{}], [{}]])", list_items(40), list_items(50))
        )),
        [2.0]
    );
    assert_eq!(
        numbers(&show(
            setup,
            &format!("[[{}], [{}]][1][49]", list_items(40), list_items(50))
        )),
        [50.0]
    );
}

#[test]
fn an_object_literal_of_more_than_sixteen_pairs_runs() {
    let pairs: Vec<String> = (0..40).map(|i| format!("k{i}: k + {i}")).collect();
    let setup = format!("state k = 100\nlet o = {{{}}}", pairs.join(", "));
    assert_eq!(numbers(&show(&setup, "len(o)")), [40.0]);
    for i in [0, 15, 16, 17, 31, 32, 39] {
        assert_eq!(
            numbers(&show(&setup, &format!("o.k{i}"))),
            [100.0 + i as f64],
            "key k{i}"
        );
    }
    // A key repeated in a later chunk: the last value wins, as inside one.
    let plain: Vec<String> = (0..30).map(|i| format!("k{i}: {i}")).collect();
    let setup = format!("let o = {{a: 1, {}, a: 2}}", plain.join(", "));
    assert_eq!(numbers(&show(&setup, "o.a")), [2.0]);
    assert_eq!(numbers(&show(&setup, "len(o)")), [31.0]);
}

#[test]
fn the_chunk_joiners_are_not_nameable_and_a_plain_concat_is_a_null_call() {
    compile_error("let x = $concat([1], [2])");
    compile_error("let x = $merge({}, {})");
    assert_eq!(texts(&show("", "str(concat([1], [2]))")), ["null"]);
}

// ---- the loop variable of an unrolled `for` -----------------------------------

#[test]
fn a_for_variable_is_seen_inside_a_nested_while_and_if() {
    let result = run("fn render() {
  let c = 0
  for i in [10, 20] {
    c = 0
    while c < 2 {
      if c == 0 {
        text i
      } else {
        text i + c
      }
      c = c + 1
    }
  }
}
");
    assert_eq!(numbers(&result), [10.0, 11.0, 20.0, 21.0]);
}

#[test]
fn a_for_variable_is_seen_inside_a_nested_for() {
    let result = run("fn render() {
  for i in [1, 2] {
    for j in [10, 20] {
      text i * j
    }
  }
}
");
    assert_eq!(numbers(&result), [10.0, 20.0, 20.0, 40.0]);
    // The inner list may use the outer variable.
    let result = run("fn render() {
  for i in [1, 2] {
    for j in [i, i + 10] {
      text j
    }
  }
}
");
    assert_eq!(numbers(&result), [1.0, 11.0, 2.0, 12.0]);
    // An inner `for` of the same name is its own variable.
    let result = run("fn render() {
  for i in [1, 2] {
    for i in [5] {
      text i
    }
  }
}
");
    assert_eq!(numbers(&result), [5.0, 5.0]);
}

#[test]
fn assigning_a_for_variable_does_not_compile() {
    for body in ["i = i + 1", "let i = 3"] {
        let msg = compile_error(&format!(
            "fn render() {{\n  for i in [1, 2] {{\n    {body}\n  }}\n}}\n"
        ));
        assert!(msg.contains("loop variable 'i'"), "{body}: {msg}");
    }
}

#[test]
fn a_function_with_a_while_that_reads_a_parameter_runs_as_a_call() {
    // Inlined, `limit` would be `n + 3` again in every round and the loop
    // would not end; a call evaluates the argument once.
    let result = run("state n = 0
state seen = 0
fn count(limit) {
  while n < limit {
    n = n + 1
    seen = seen + limit
  }
}
count(n + 3)
fn render() {
  element Root {
    text seen
  }
}
");
    assert_eq!(numbers(&result), [9.0]);
}

// ---- the type checker and locals ------------------------------------------------

#[test]
fn a_name_the_function_declares_later_is_its_local_for_typing_and_for_running() {
    let setup = "let x = 1
fn f() {
  let s: string = x
  let x = \"hi\"
  return x
}
fn g() {
  let seen = str(x)
  let x = 7
  return seen
}";
    assert_eq!(texts(&show(setup, "f()")), ["hi"]);
    assert_eq!(texts(&show(setup, "g()")), ["null"]);
    // The global is untouched.
    assert_eq!(numbers(&show(setup, "x")), [1.0]);
}

// ---- the conditional expression -------------------------------------------------

/// Two globals, each bumped by one function: the state shows which ran.
fn ternary_setup(c: &str, d: &str) -> String {
    format!(
        "state a = 0
state b = 0
state c = {c}
state d = {d}
fn left() {{
  a = a + 1
  return 1
}}
fn right() {{
  b = b + 1
  return 2
}}
"
    )
}

#[test]
fn a_ternary_runs_only_the_branch_it_picks() {
    for (c, left) in [
        ("1", true),
        ("\"x\"", true),
        ("true", true),
        ("0", false),
        ("\"\"", false),
        ("false", false),
    ] {
        let setup = format!("{}let r = c ? left() : right()", ternary_setup(c, "0"));
        let (a, b, r) = if left {
            (1.0, 0.0, 1.0)
        } else {
            (0.0, 1.0, 2.0)
        };
        assert_eq!(numbers(&show(&setup, "a")), [a], "c = {c}");
        assert_eq!(numbers(&show(&setup, "b")), [b], "c = {c}");
        assert_eq!(numbers(&show(&setup, "r")), [r], "c = {c}");
    }
}

#[test]
fn nested_ternaries_pick_one_value_and_run_one_leaf() {
    let value = |c: &str, d: &str, expr: &str| {
        let setup = format!("{}let r = {expr}", ternary_setup(c, d));
        numbers(&show(&setup, "r"))
    };
    // Right-associative: `c ? left() : (d ? right() : 3)`.
    let chain = "c ? left() : d ? right() : 3";
    assert_eq!(value("1", "1", chain), [1.0]);
    assert_eq!(value("0", "1", chain), [2.0]);
    assert_eq!(value("0", "0", chain), [3.0]);
    // A ternary in the middle branch.
    let middle = "c ? d ? left() : right() : 3";
    assert_eq!(value("1", "1", middle), [1.0]);
    assert_eq!(value("1", "0", middle), [2.0]);
    assert_eq!(value("0", "1", middle), [3.0]);
    // Exactly one of the leaves ran.
    let setup = format!(
        "{}let r = c ? d ? left() : right() : 3",
        ternary_setup("1", "0")
    );
    assert_eq!(numbers(&show(&setup, "a")), [0.0]);
    assert_eq!(numbers(&show(&setup, "b")), [1.0]);
}

#[test]
fn a_ternary_is_an_argument_an_object_value_an_attribute_and_a_return_value() {
    // An argument of a host call and of a user function.
    assert_eq!(
        texts(&show("state c = 1", "str(c ? \"yes\" : \"no\")")),
        ["yes"]
    );
    assert_eq!(
        texts(&show("state c = 0", "str(c ? \"yes\" : \"no\")")),
        ["no"]
    );
    let setup = "state c = 1\nfn id(x) {\n  let t = x\n  return t\n}";
    assert_eq!(numbers(&show(setup, "id(c ? 5 : 6)")), [5.0]);
    // A value on the stack below the jumps survives them.
    assert_eq!(
        texts(&show(
            "state c = 1",
            "str(1) + (c ? \"a\" : \"b\") + str(2)"
        )),
        ["1a2"]
    );
    // An object value (the `:` of the pair and of the ternary).
    let setup = "state c = 1\nlet o = {v: c ? 1 : 2, w: 3}";
    assert_eq!(numbers(&show(setup, "o.v")), [1.0]);
    assert_eq!(numbers(&show(setup, "o.w")), [3.0]);
    let setup = "state c = 0\nlet o = {v: c ? 1 : 2, w: 3}";
    assert_eq!(numbers(&show(setup, "o.v")), [2.0]);
    // An attribute value.
    for (c, class) in [(1, "on"), (0, "off")] {
        let result = run(&format!(
            "state c = {c}
fn render() {{
  element Root {{
    attribute class c ? \"on\" : \"off\"
    text \"x\"
  }}
}}
"
        ));
        assert_eq!(result.elements[0].attributes["class"].as_str(), class);
    }
    // A return value.
    let setup = "fn size(n) {\n  return n > 1 ? \"big\" : \"small\"\n}";
    assert_eq!(texts(&show(setup, "size(3)")), ["big"]);
    assert_eq!(texts(&show(setup, "size(0)")), ["small"]);
}

#[test]
fn a_ternary_in_a_function_with_locals() {
    let setup = "fn g(p) {
  let t = p * 2
  return t > 5 ? t : 0 - t
}
fn h(p) {
  let t = p
  return t ? \"y\" : \"n\"
}
fn fact(n) {
  let m = n
  return m <= 1 ? 1 : m * fact(m - 1)
}";
    assert_eq!(numbers(&show(setup, "g(3)")), [6.0]);
    assert_eq!(numbers(&show(setup, "g(1)")), [-2.0]);
    assert_eq!(texts(&show(setup, "h(0)")), ["n"]);
    assert_eq!(texts(&show(setup, "h(2)")), ["y"]);
    assert_eq!(texts(&show(setup, "h(\"\")")), ["n"]);
    assert_eq!(texts(&show(setup, "h(\"s\")")), ["y"]);
    // The recursive branch is not evaluated at the base case, or this would
    // never end: only one branch runs.
    assert_eq!(numbers(&show(setup, "fact(5)")), [120.0]);
}

#[test]
fn a_ternary_inside_a_loop() {
    let setup = "state s = 0
state i = 0
while i < 3 {
  s = s + (i % 2 ? 1 : 10)
  i = i + 1
}";
    assert_eq!(numbers(&show(setup, "s")), [21.0]);
}

#[test]
fn a_ternary_with_a_missing_branch_does_not_compile() {
    compile_error("let x = true ? 1");
    compile_error("let x = true ? 1 :");
}

// ---- the program's result value --------------------------------------------------

fn value_f64(result: &WasmExecutionResult) -> Option<f64> {
    result.value.as_f64()
}

#[test]
fn a_top_level_return_is_the_result_of_the_program() {
    let result = run("return 1 + 2");
    assert_eq!(value_f64(&result), Some(3.0));
    // Not folded: the value is computed at run time.
    let result = run("let a = 4\nlet b = 5\nreturn a * b");
    assert_eq!(value_f64(&result), Some(20.0));
    let result = run("return \"done\"");
    assert_eq!(result.value, serde_json::json!("done"));
}

#[test]
fn the_result_may_be_an_object_or_a_list() {
    let result = run("let n = 2\nreturn {name: \"Ada\", n: n, tags: [\"a\", n]}");
    assert_eq!(result.value["name"], serde_json::json!("Ada"));
    assert_eq!(result.value["n"].as_f64(), Some(2.0));
    assert_eq!(result.value["tags"][0], serde_json::json!("a"));
    assert_eq!(result.value["tags"][1].as_f64(), Some(2.0));
    let result = run("return [1, 2]");
    assert_eq!(result.value.as_array().map(Vec::len), Some(2));
}

#[test]
fn a_program_without_a_top_level_return_has_a_null_result() {
    assert!(run("let x = 1").value.is_null());
    assert!(run("let x = 1\nreturn").value.is_null());
    assert!(run("let y = 2").value.is_null());
}

#[test]
fn statements_after_a_top_level_return_do_not_run() {
    let result = run("state n = 0\nn = 1\nreturn n\nn = 2\nelement Root {\n  text n\n}\n");
    assert_eq!(value_f64(&result), Some(1.0));
    assert!(result.elements.is_empty());
}

#[test]
fn a_top_level_return_inside_if_or_while_ends_the_program() {
    let result = run("let c = true\nif c {\n  return 7\n}\nreturn 8");
    assert_eq!(value_f64(&result), Some(7.0));
    let result = run("let c = false\nif c {\n  return 7\n}\nreturn 8");
    assert_eq!(value_f64(&result), Some(8.0));
    let result = run("let i = 0
while i < 100 {
  i = i + 1
  if i == 3 {
    return i * 10
  }
}
return 0
");
    assert_eq!(value_f64(&result), Some(30.0));
}

#[test]
fn render_still_runs_after_a_top_level_return_and_does_not_change_the_result() {
    // The result is taken when the top level returns; `render` then runs once,
    // as it does for a program that ends without a `return`, and its own
    // `return 99` is not the result.
    let result = run("state n = 0
fn render() {
  element Root {
    text n
  }
  return 99
}
n = 5
return n + 1
n = 6
");
    assert_eq!(value_f64(&result), Some(6.0));
    assert_eq!(numbers(&result), [5.0]);
    // Without a top-level return the result is null, whatever `render` returns.
    let result = run("fn render() {\n  return 99\n}\nlet x = 1");
    assert!(result.value.is_null());
}

#[test]
fn a_function_return_value_is_not_the_program_result() {
    let result = run("fn f() {\n  return 7\n}\nlet r = f()");
    assert!(result.value.is_null());
    let result = run("fn f() {\n  return 7\n}\nf()");
    assert!(result.value.is_null());
    let result = run("fn f() {\n  return 7\n}\nreturn f() + 1");
    assert_eq!(value_f64(&result), Some(8.0));
}

// ---- `++` ------------------------------------------------------------------------

#[test]
fn double_plus_joins_values_as_str_does() {
    assert_eq!(texts(&show("", "\"n=\" ++ 1")), ["n=1"]);
    assert_eq!(texts(&show("", "\"n=\" ++ 1.5")), ["n=1.5"]);
    assert_eq!(texts(&show("", "\"a\" ++ \"b\" ++ \"c\"")), ["abc"]);
    assert_eq!(texts(&show("", "1 ++ 2")), ["12"]);
    assert_eq!(texts(&show("", "\"ok: \" ++ true")), ["ok: true"]);
    assert_eq!(
        texts(&show("let s = \"x\"\nlet n = 3", "s ++ n ++ s")),
        ["x3x"]
    );
    // The same text as `str` gives for a list or an object, with no quotes
    // added around a string.
    let joined = show("", "\"l=\" ++ [1, 2]");
    let via_str = show("", "str([1, 2])");
    assert_eq!(texts(&joined)[0], format!("l={}", texts(&via_str)[0]));
    // `+` is unchanged.
    assert_eq!(texts(&show("", "\"a\" + \"b\"")), ["ab"]);
}

#[test]
fn double_plus_has_the_type_string() {
    run("let s: string = \"n=\" ++ 1");
    let msg = compile_error("let n: number = \"a\" ++ 1");
    assert!(!msg.is_empty());
}

// ---- a nested function sees the globals, not the locals around it ----------------

#[test]
fn a_nested_function_reading_an_enclosing_local_is_refused_like_an_undeclared_name() {
    let top = compile_error("fn f() {\n  return zzz\n}");
    let nested = compile_error("fn outer() {\n  let a = 1\n  fn inner() {\n    return a\n  }\n}");
    assert!(top.contains("zzz"), "{top}");
    assert!(nested.contains("'a'"), "{nested}");
    compile_error("fn outer(p) {\n  fn inner() {\n    return p\n  }\n}");
}

#[test]
fn a_nested_function_is_typed_against_the_globals() {
    // `a` in `inner` is the global (a number), not the string local of `outer`.
    run("let a = 1\nfn outer() {\n  let a = \"s\"\n  fn inner() {\n    let n: number = a\n  }\n}");
    compile_error(
        "let a = 1\nfn outer() {\n  let a = \"s\"\n  fn inner() {\n    let s: string = a\n  }\n}",
    );
}

// ---- a `for` item that is not a literal is evaluated once per round ---------------

const TICK: &str = "state calls = 0
fn tick() {
  calls = calls + 1
  return calls
}
";

#[test]
fn a_call_item_runs_once_per_round_however_often_it_is_read() {
    // Zero reads: the call still runs, once per round.
    let result = run(&format!(
        "{TICK}for z in [tick(), tick()] {{\n  text 0\n}}\nreturn calls"
    ));
    assert_eq!(value_f64(&result), Some(2.0));
    // One read.
    let result = run(&format!(
        "{TICK}for x in [tick(), tick()] {{\n  text x\n}}\nreturn calls"
    ));
    assert_eq!(value_f64(&result), Some(2.0));
    assert_eq!(numbers(&result), [1.0, 2.0]);
    // Three reads: the same value each time.
    let result = run(&format!(
        "{TICK}for x in [tick(), tick()] {{\n  text x\n  text x\n  text x\n}}\nreturn calls"
    ));
    assert_eq!(value_f64(&result), Some(2.0));
    assert_eq!(numbers(&result), [1.0, 1.0, 1.0, 2.0, 2.0, 2.0]);
}

#[test]
fn a_call_item_is_evaluated_in_its_own_round() {
    // Not all up front: the second call sees what the first round did.
    let result = run(&format!(
        "{TICK}for x in [tick(), tick() * 10] {{\n  calls = calls + 100\n  text x\n}}\nreturn calls"
    ));
    assert_eq!(numbers(&result), [1.0, 1020.0]);
    assert_eq!(value_f64(&result), Some(202.0));
}

#[test]
fn a_variable_item_is_read_once_per_round() {
    // The body changes `n`; the item is the value `n` had when the round began.
    let result = run("let n = 1\nfor x in [n] {\n  n = n + 1\n  text x\n  text n\n}");
    assert_eq!(numbers(&result), [1.0, 2.0]);
}

#[test]
fn nested_for_loops_evaluate_each_item_once_per_round() {
    let result = run(&format!(
        "{TICK}for a in [tick(), tick()] {{\n  for b in [tick(), tick()] {{\n    text a * 100 + b\n  }}\n}}\nreturn calls"
    ));
    assert_eq!(numbers(&result), [102.0, 103.0, 405.0, 406.0]);
    assert_eq!(value_f64(&result), Some(6.0));
}

#[test]
fn a_for_item_in_a_recursive_function_is_local_to_the_call() {
    let result = run("state calls = 0
fn probe(v) {
  calls = calls + 1
  return v
}
fn walk(n) {
  if n > 0 {
    for x in [probe(n)] {
      walk(n - 1)
      text x
    }
  }
}
fn render() {
  walk(3)
  text calls
}
");
    assert_eq!(numbers(&result), [1.0, 2.0, 3.0, 3.0]);
}

// ---- event handlers: `on EVENT HANDLER` and `execute_event` -------------------

fn try_run_event(
    source: &str,
    handler: &str,
    payload: serde_json::Value,
) -> anyhow::Result<WasmExecutionResult> {
    let binary = Compiler::compile(source).unwrap_or_else(|e| panic!("does not compile: {e}"));
    WasmRuntime::new()
        .expect("runtime")
        .execute_event(&binary, handler, payload)
}

fn run_event(source: &str, handler: &str, payload: serde_json::Value) -> WasmExecutionResult {
    try_run_event(source, handler, payload).unwrap_or_else(|e| panic!("does not run: {e:#}"))
}

const COUNTER: &str = "state count = 0
fn bump(ev) {
  count = count + ev.amount
}
fn reset() {
  count = 0
}
fn render() {
  element Button {
    on click bump
    text count
  }
}
";

#[test]
fn a_handler_changes_a_global_and_render_shows_it_in_the_same_run() {
    let result = run_event(COUNTER, "bump", serde_json::json!({"amount": 3.0}));
    assert_eq!(numbers(&result), [3.0]);
    // Plain `execute` runs no handler.
    assert_eq!(numbers(&run(COUNTER)), [0.0]);
    // Nothing persists: a second run starts again from the top.
    let again = run_event(COUNTER, "bump", serde_json::json!({"amount": 4.0}));
    assert_eq!(numbers(&again), [4.0]);
}

#[test]
fn the_element_carries_the_handler_as_an_attribute() {
    let result = run(COUNTER);
    let button = result
        .elements
        .iter()
        .find(|e| e.tag == "Button")
        .expect("the button");
    assert_eq!(button.attributes["on:click"], "bump");
}

#[test]
fn a_handler_without_a_parameter_ignores_the_payload() {
    let source = "state count = 5
fn reset() {
  count = 0
}
fn render() {
  element Button {
    on click reset
    text count
  }
}
";
    for payload in [
        serde_json::Value::Null,
        serde_json::json!({"amount": 9}),
        serde_json::json!("x"),
    ] {
        let result = run_event(source, "reset", payload);
        assert_eq!(numbers(&result), [0.0]);
    }
}

#[test]
fn a_handler_may_follow_the_element_that_names_it() {
    let source = "element Button {
  on click later
}
state seen = 0
fn later(ev) {
  seen = ev
}
fn render() {
  text seen
}
";
    let result = run_event(source, "later", serde_json::json!(8.0));
    assert_eq!(numbers(&result), [8.0]);
}

#[test]
fn a_handler_can_emit_an_event_and_request_an_action() {
    let source = "element Button {
  on click go
}
fn go(ev) {
  emit(\"changed\", ev)
  navigate \"/next\"
}
";
    let result = run_event(source, "go", serde_json::json!("hi"));
    let changed: Vec<&WasmEvent> = result
        .events
        .iter()
        .filter(|e| e.name == "changed")
        .collect();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].payload, serde_json::json!("hi"));
    assert!(result
        .actions
        .iter()
        .any(|a| matches!(a, WasmAction::Navigate(url) if url == "/next")));
}

#[test]
fn the_handler_runs_after_a_top_level_return_and_the_result_is_the_top_levels() {
    let source = "state n = 0
fn add(ev) {
  n = n + ev
}
fn render() {
  text n
}
element Button {
  on click add
}
return 1
";
    let result = run_event(source, "add", serde_json::json!(5.0));
    assert_eq!(value_f64(&result), Some(1.0));
    assert_eq!(numbers(&result), [5.0]);
}

#[test]
fn an_unknown_handler_and_render_are_refused_before_anything_runs() {
    for name in ["nothing", "render", "count", ""] {
        let err = try_run_event(COUNTER, name, serde_json::Value::Null)
            .expect_err("not a handler of this program");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!("unknown event handler '{name}'")),
            "{name}: {msg}"
        );
    }
}

#[test]
fn a_handler_that_blows_a_budget_is_stopped() {
    let source = "state s = \"a\"
fn grow(ev) {
  let i = 0
  while i < 40 {
    s = s + s
    i = i + 1
  }
}
element Button {
  on click grow
}
";
    let err = try_run_event(source, "grow", serde_json::Value::Null)
        .expect_err("the loop must not run to the end");
    assert!(format!("{err:#}").contains("MAX_VALUE_BYTES"), "{err:#}");
}

#[test]
fn a_handler_name_that_is_a_function_but_not_a_handler_is_refused() {
    // `reset` is named by no `on` line, so it has no handler entry.
    let source = "state count = 1
fn reset() {
  count = 0
}
fn render() {
  text count
}
";
    let err = try_run_event(source, "reset", serde_json::Value::Null).expect_err("not a handler");
    assert!(format!("{err:#}").contains("unknown event handler 'reset'"));
}

#[test]
fn handler_names_with_separators_or_odd_characters_or_over_long_are_refused() {
    let long = "h".repeat(10_000);
    for name in [
        "on:bump",
        "on:on:bump",
        "bump ",
        " bump",
        "bump\n",
        "bump:render",
        "bump/../render",
        "b\u{0}ump",
        long.as_str(),
    ] {
        let err = try_run_event(COUNTER, name, serde_json::Value::Null)
            .expect_err("not the name of a handler");
        let msg = format!("{err:#}");
        assert!(msg.contains("unknown event handler"), "{name:?}: {msg}");
        assert!(msg.len() < 200, "the name is echoed cut short: {msg}");
    }
    // The plain name still runs.
    assert!(try_run_event(COUNTER, "bump", serde_json::json!({"amount": 1.0})).is_ok());
}

#[test]
fn an_oversized_payload_is_refused_before_anything_runs() {
    let big = serde_json::Value::String("x".repeat(spine_wasm::MAX_VALUE_BYTES + 1));
    let err = try_run_event(COUNTER, "bump", big).expect_err("too large");
    assert!(format!("{err:#}").contains("MAX_VALUE_BYTES"), "{err:#}");
}

#[test]
fn a_handler_that_loops_forever_is_stopped_by_the_fuel_cap() {
    let source = "fn spin(ev) {
  let i = 0
  while i < 1 {
    i = 0
  }
}
element Button {
  on click spin
}
";
    let binary = Compiler::compile(source).unwrap_or_else(|e| panic!("does not compile: {e}"));
    let runtime = WasmRuntime::with_fuel(1_000_000).expect("runtime");
    let started = std::time::Instant::now();
    let err = runtime
        .execute_event(&binary, "spin", serde_json::Value::Null)
        .expect_err("the loop must be stopped");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert!(
        format!("{err:#}").to_lowercase().contains("fuel"),
        "{err:#}"
    );
}
