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
- A local read before it is assigned is null, as an unset global is. The type
  checker agrees with this: at the start of a function every local it declares
  (parameters, `let` and `for` variables, wherever in the body) is declared as
  unknown (`any`) until its `let` is checked, so a read before a later `let`
  is typed as the local, not as a global of the same name.
- There are no closures: a function defined inside another sees only its own
  locals and the globals, not the locals of the function around it. The type
  checker agrees: a nested function is checked against the globals (and its own
  parameters and locals), so a read of a local of the enclosing function is an
  `Undefined variable` error, exactly as a read of a name declared nowhere is in
  a top-level function, and a global of the same name is typed as the global.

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

`/` and `%` give null for a zero divisor.

A name may start with a keyword (`letter`, `iffy`, `returned`, `format`,
`trueish`, `false_count`): a keyword is a whole word, so `true` and `false` are
booleans only when no letter, digit or `_` follows them.

#### Conditional expression

`COND ? A : B` is `A` when `COND` is true and `B` otherwise. It has the lowest
precedence, so `a || b ? x : y` is `(a || b) ? x : y`, and it is
right-associative: `a ? 1 : b ? 2 : 3` is `a ? 1 : (b ? 2 : 3)`. A ternary may
be the middle branch of another (`a ? b ? 1 : 2 : 3`). Whitespace and newlines
are allowed around `?` and `:`. Put it in parentheses to use it as an operand
(`s + (i % 2 ? 1 : 10)`).

```
let size = n > 1 ? "big" : "small"
let o = {label: on ? "on" : "off", n: 1}   // the `:` of a pair and of a ternary
element Root {
    attribute class on ? "active" : "idle"
}
fn sign(n) {
    return n < 0 ? "negative" : n == 0 ? "zero" : "positive"
}
```

- Only the chosen branch is evaluated: the code is `cond; JumpIfNot(else); A;
  Jump(end); else: B`, as for `if`. A call or a recursive call in the other
  branch does not run.
- The condition is true by the same rule as `if` and `while`: not `false`,
  `null`, `0` or `""`. A constant condition (`true ? 1 : 2`, `0 ? 1 : 2`) is
  folded at compile time and the other branch is dropped.
- The type is the common type of the two branches when they agree, and unknown
  (`any`) when they differ. Every part is type-checked.
- Each ternary adds a nesting level to the parser's limit while its branches
  are parsed, so a chain of more than 16 is a parse error; each adds up to
  three basic blocks to the program's block budget.
- There is no `if ... else ...` expression: `if` is a statement, and the
  ternary is the conditional expression.

`+` joins two strings and adds two numbers. A string with a number is a type
error: convert the number with `str(x)`.

```
state label = "items: " + str(3)    // items: 3
```

`++` joins any two values as text: each side is converted as `str` converts it
(a string as it is, a number without `.0` when whole, `true`, `false`, `null`,
JSON for a list or an object), so `"n=" ++ 1` is `"n=1"` and `1 ++ 2` is
`"12"`. It has the precedence and left associativity of `+` and `-`, its type
is `string`, and two string literals are joined at compile time. There is no
unary plus, so `a ++ b` is always the join. The same limit applies as for `+`:
a result over 64 KiB stops the run with `MAX_VALUE_BYTES`.

```
state label = "items: " ++ 3        // items: 3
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
  value. A literal has at most 256 pairs (a longer one is a parse error), and
  both kinds count against the nesting limit.
- The host takes at most 32 arguments in one built-in call, which is not a
  limit on a literal: a list of more than 32 items is built in chunks of 32,
  in source order, and a literal of more than 16 pairs in chunks of 16, and
  each chunk after the first is joined to the rest by a compiler-internal
  built-in (`$concat` for two lists, `$merge` for two objects, the later
  object's keys winning, so a key repeated in a later chunk still keeps the
  last value). The joined value is still one host value of at most 64 KiB
  (`MAX_VALUE_BYTES`). A name that starts with `$` is not an identifier, so a
  program cannot call either; a call to `concat` is any other name, which
  gives null.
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

Unrolling copies the body once per item with every read of the loop variable
replaced by that item (a literal) or by a read of a hidden variable holding it
(see the last point). The loop variable is therefore a fixed value in each
copy, not a variable:

- The replacement reaches into `if` and `else`, `while`, nested `for`, and
  element bodies and attributes, and into every expression position. An inner
  `for` over the same name declares a new variable: inside it the name is the
  inner one, and an outer item is not put in its place (the inner list itself
  is still replaced).
- It does not enter a nested `fn`: there are no closures, so a function
  defined inside the loop sees the global of that name (or null), not the item.
- Assigning the loop variable (`i = i + 1`) or declaring it again with `let`
  inside the loop is a compile error, since it could only write to nothing and
  later reads would still see the item. Use another variable.
- An item that is a number, string or boolean literal is copied into each read.
  Any other item (a call, a variable, an operator, a list or an object) is
  evaluated once per round, when the round begins, into a hidden variable named
  `$for0`, `$for1`, ... (a name a program cannot write; one per `for`, numbered
  in compile order), and each read of `x` reads that variable. So
  `for x in [f(), g()] { ... }` calls `f` in the first round and `g` in the
  second, once each however many times `x` is read (even none), a later item is
  evaluated after the earlier round has run, and what the body assigns later
  does not change `x` (`for x in [n] { n = n + 1 ... }` keeps `x` at the old
  `n`). The hidden variable is local inside a function, so a recursive call has
  its own, and global at the top level.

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
used as a statement drops it. A function can be named as an event handler by
an element; see "Events".

### Program result

A `return EXPR` at the top level (outside every function, in an `if` or a
`while` too) ends the top-level code, and its value is the result of the
program. A program that ends without one, or with a bare `return`, has the
result null. The result is the `value` field of the execution result
(`WasmExecutionResult`) and the `value` key of the daemon's `execute_binary`
reply; it is null by default, and a reader that does not know the key ignores
it. A function's `return` is unchanged: its value goes to the caller, not to
the program, unless the top level returns it (`return f()`). Any type is
accepted, and the value is counted against the same size limits as any other
value (`MAX_VALUE_BYTES`, 64 KiB).

```
let total = 1 + 2
return {sum: total, ok: true}      // the result: {"sum": 3, "ok": true}
```

A top-level `return` does not skip `render`: the exported `render` still runs
once after the top level ends, as it does when the top level ends without a
`return`. The result is taken when the top level returns, before `render` runs,
so `render`, and any value it returns, cannot change it.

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
ends (after a top-level `return` too; see "Program result"). A `text` inside an `element` is a child of that element; a `text`
outside every element has no parent.

### Events

An element names the function that handles one of its events with an `on`
line, on its own line in the element body (only there: a variable or function
called `on`, `once` or `online` anywhere else is unaffected):

```
state count = 0
fn bump(ev) {
    count = count + ev.amount
}
fn render() {
    element Button {
        on click bump
        text "Add"
    }
}
```

`on EVENT HANDLER`: `EVENT` is an identifier (`click`, `submit`, ...) and
`HANDLER` is the name of a function defined at the top level (not nested in a
block or another function) that takes zero or one parameter. The definition may
come after the element. An unknown handler, a nested function, or a handler
with two or more parameters is a compile error naming the handler. The
parameter, if any, is the event payload; it has no type unless annotated. Two
`on` lines for the same event on one element: the later one wins. `render`
cannot be a handler (`'render' cannot be an event handler`, naming the event):
the backend runs it after the handler anyway.

What it compiles to:

- an attribute on the element, key `on:EVENT` and value the handler's name, a
  plain string like any `attribute` (so a result element carries
  `on:click` = `bump`);
- the handler's body is always emitted, called or not (it is in
  `exported_functions` under its own name, like every function), and the
  compiler adds an entry for dispatch under `on:NAME` (`on:bump`): a small
  trampoline that takes the payload as its one argument, drops it first if the
  handler takes none, calls the handler and pops the handler's return value, so
  the value stack is balanced when `render` starts. The backend only ever calls an
  `on:NAME` entry, so a handler's parameter count never reaches it and no
  other function or instruction index can be dispatched. The names carry a
  colon, which no function name can.

Dispatch is in the backend only:
`WasmRuntime::execute_event(&binary, handler, payload)`. It runs

1. the top level, exactly as `execute` does (a top-level `return` ends it;
   its value is still the program result);
2. the handler once, with `payload` (a JSON value) as its argument, also after
   a top-level `return`; its return value is discarded;
3. `render` once, if exported.

`handler` is the name an element's `on:EVENT` attribute carries. A name that
has no `on:NAME` export, or is `render`, is an error (`unknown event handler
'x'`) returned before anything runs, as is a name that is not an identifier of
at most 256 bytes (so none with `:`, a space or a control character), and an
`on:NAME` export that is not the trampoline of the function called `NAME`. A
payload over `MAX_VALUE_BYTES` or nested deeper than `MAX_VALUE_DEPTH` is
refused up front. `execute` itself runs no handler. Every budget (fuel,
deadline, call depth, live bytes) covers the whole run: fuel and the deadline
are one allowance for the top level, the handler and `render` together.

Limits. Nothing persists between runs: a handler's changes to globals are seen
by `render` in that same run and are gone afterwards, as the program is
started from the top each time. There is no daemon command, no wire change and
no gateway route for dispatch; only the backend API exists. A handler cannot
be given a payload by a program, only by the host that calls `execute_event`.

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
