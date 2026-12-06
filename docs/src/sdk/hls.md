# HLS Scripting

HLS (SPINE Scripting) is a domain-specific language for server-side execution.

## Execute via Agent

```rust
let result = client.execute_hls("state n = 42 * 2\nelement Root {\n  text n\n}").await?;
println!("Result: {:?}", result);
```

## Language Features

Statements follow one another with nothing between them: there is no `;`. A
program is refused if anything is left after the last statement that parses.
A string literal ends at the next `"` and has no escape syntax. A variable is
global or local to one function call; see "Scope" below.

### Variables

```
let x = 42
let name = "SPINE"
let flag = true
state count = 0
```

### Scope

- `state NAME = ...` and any `let` at the top level of the program are global.
  Top-level code has no frame: every variable there is global.
- Inside a function body (`render` too), the function's parameters, every
  `let NAME` and every `for` variable are local to that one call. They are
  created fresh by each call and are gone when it returns, so a recursive call
  does not overwrite the parameters of the call that made it.
- Inside a function, `NAME = EXPR` and a read of `NAME` mean the local if the
  function declares a local of that name (a parameter, a `let` anywhere in the
  body, or a `for` variable), and the global otherwise. The scope is the whole
  function body, not a block, so a local shadows a global of the same name from
  the first statement to the last.
- A local read before it is assigned is null, as an unset global is.
- There are no closures: a function defined inside another sees only its own
  locals and the globals, not the locals of the function around it.

```
let total = 0
fn add(total) {      // `total` here is the parameter, not the global
    total = total + 1
    return total
}
let r = add(5)       // 6; the global `total` is still 0
```

### Expressions

```
let sum = 1 + 2 * 3      // 7
let eq = 10 == 10        // true
let neg = -5
let rest = 7 % 3         // 1
```

`/` and `%` give null for a zero divisor. There is no conditional expression,
property access or indexing.

`+` joins two strings and adds two numbers. A string with a number is a type
error: convert the number with `str(x)`.

```
state label = "items: " + str(3)    // items: 3
```

A join that would pass the host's string size limit (64 KiB) stops the run
with a `MAX_VALUE_BYTES` error, so doubling a string in a loop ends in that
error rather than in memory.

### Conditionals

```
state score = 85
state grade = "C"
if score >= 90 {
    grade = "A"
} else {
    grade = "B"
}
```

`if` is a statement. `else` is followed by a block or by `else if`:

```
if score >= 90 {
    grade = "A"
} else if score >= 80 {
    grade = "B"
} else {
    grade = "C"
}
```

`else if C { .. }` is the same program as `else { if C { .. } }`. A chain may
have up to 64 `else if` links; a longer one is a parse error. The links do not
count against the parser's nesting limit (16), which still bounds blocks nested
inside one another.

### Loops

```
let sum = 0
let i = 1
while i <= 100 {
    sum = sum + i
    i = i + 1
}
```

`for item in [1, 2, 3] { ... }` is unrolled by the compiler and needs a list
literal; a `for` over anything else is a compile error.

### Functions

```
fn factorial(n) {
    if n <= 1 {
        return 1
    }
    return n * factorial(n - 1)
}
let result = factorial(10)
```

A call leaves one value, the `return` value (null if there is none); a call
used as a statement drops it. Event handlers are not part of the grammar.

### Built-ins

A call to any other name is a host built-in. Each takes its arguments in call
order and leaves one result; a wrong number of arguments gives null.

| Call                   | Result                                                                                                  |
| ---------------------- | ------------------------------------------------------------------------------------------------------- |
| `len(x)`               | characters of a string, items of a list, keys of an object; null for anything else                      |
| `str(x)`               | a string unchanged; a number as text without `.0` when whole; `true`, `false`, `null`; JSON for a list or object |
| `num(x)`               | a number unchanged; a string that parses as a number; null otherwise                                    |
| `list(a, b, ...)`      | the list of its arguments                                                                               |
| `object(k1, v1, ...)`  | the object of its pairs; null for an odd count or a key that is not a string                            |
| `print(x)`             | null; logs `x` at debug level                                                                           |
| `emit(name, payload)`  | null; emits an event (the payload is optional)                                                          |
| `reason(query)`        | null; asks for a reasoning step                                                                         |
| `remember(key, value)` | null; stores knowledge tagged `hls`                                                                     |
| `query_memory(query)`  | null; queries stored knowledge (limit 5)                                                                |

Any other name gives null.

### Rendering

The backend runs the function exported as `render` once, after the top level
ends. A `text` inside an `element` is a child of that element; a `text`
outside every element has no parent.

## Offline Compilation

```rust
use spine_agent::Compiler;

match Compiler::compile("let x = 1 + 2") {
    Ok(binary) => {
        println!("Instructions: {}", binary.instructions.len());
        println!("Exports: {:?}", binary.exported_functions.keys());
    }
    Err(e) => eprintln!("Compile error: {}", e),
}
```

## SpineBinary Format

| Field                | Type                     | Description                   |
| -------------------- | ------------------------ | ----------------------------- |
| `instructions`       | `Vec<Instruction>`       | Compiled bytecode             |
| `data`               | `Vec<u8>`                | Static data section           |
| `render_start`       | `usize`                  | Not read by the backend; it runs the export named `render` |
| `exported_functions` | `BTreeMap<String, usize>` | Named function entries       |
| `capabilities`       | `Vec<String>`            | Required runtime capabilities |
