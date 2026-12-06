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

`/` and `%` give null for a zero divisor. There is no conditional expression.

`+` joins two strings and adds two numbers. A string with a number is a type
error: convert the number with `str(x)`.

```
state label = "items: " + str(3)    // items: 3
```

A join that would pass the host's string size limit (64 KiB) stops the run
with a `MAX_VALUE_BYTES` error, so doubling a string in a loop ends in that
error rather than in memory.

### Lists, objects and access

```
let user = {
    name: "Ada",
    "home town": "London",
    langs: ["en", "fr"],
}
let rows = [{title: "a", n: 1}, {title: "b", n: 2}]
let first = rows[0].title    // "a"
let fr = user.langs[1]       // "fr"
let city = user["home town"] // "London"
let c = "héllo"[1]           // "é"
let missing = user.age       // null
```

A key is an identifier or a string literal, and a trailing comma is allowed.
There are no comments inside a literal. Grammar (expression position only):

```
object  = "{" [ pair { "," pair } [ "," ] ] "}"
pair    = ( identifier | string ) ":" expr
access  = primary { "." identifier | "[" expr "]" }
```

- `[a, b, ...]` is a list of any expressions, not only constants; it is the
  `list` built-in.
- An object literal is the `object` built-in. A repeated key keeps the last
  value. A literal has at most 16 pairs (a longer one is a parse error), a
  list at most 32 items at run time, and both count against the nesting limit.
- `a.b` and `a[i]` are the `get` built-in: `a.b` is `get(a, "b")`. An object
  with a string key gives the value; a list with a non-negative whole number
  in range gives the item; a string with such a number gives the one-character
  string (by Unicode scalar value, not byte). A missing key, a fractional,
  negative or out-of-range index, or any other combination gives null; an
  access never stops the run.
- An access applies to any primary: `a.b.c`, `a[0].name`, `f(x).y`,
  `{a: 1}.a`, `[1, 2][0]`, `(a + b).c`. A `.` or `[` must follow with no space
  or newline before it, so `x` on one line and `[1]` on the next are not
  joined, and `1.5` is a number. A property name starts with a letter or `_`.
  A chain has at most 16 links.
- Values are immutable. Assignment to a property or an index (`a.b = 1`,
  `a[0] = 1`) is a parse error: build a new object instead.
- An object literal type-checks as an object, and an access as an unknown
  (`any`) type; every value and index expression is checked.
- A block's `{` is never an object: an object literal starts only where an
  expression starts, and `if x { .. }`, `while c { .. }`, `for i in [1, 2] { .. }`
  and `fn f() { .. }` put the block after a complete expression.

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
| `get(c, k)`            | `c[k]`: the value of a string key in an object, the item at a whole-number index of a list, the character at an index of a string; null otherwise (`a.b` and `a[i]` compile to it) |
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
