// Allow dead code for compiler infrastructure and future language features
#![allow(dead_code)]

use nom::{
    branch::alt,
    bytes::complete::{tag, take_while, take_while1},
    character::complete::{char as nom_char, digit1, multispace0, multispace1},
    combinator::{map, opt, peek, recognize, value},
    multi::{many0, separated_list0},
    sequence::{preceded, terminated},
    IResult, Parser,
};
use spine_protocol::{
    Instruction, ProtocolBinOp, ProtocolUnaryOp, SpineBinary, MAX_PROGRAM_INSTRUCTIONS,
};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};

// =============================================================================
// SOURCE LOCATION TRACKING
// =============================================================================

/// Source location span for error reporting.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Compute (line, column) from source text and byte offset.
    pub fn line_col(&self, source: &str) -> (usize, usize) {
        let mut line = 1;
        let mut col = 1;
        for (i, ch) in source.char_indices() {
            if i >= self.start {
                break;
            }
            if ch == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
        }
        (line, col)
    }

    /// Merge two spans into one covering both.
    pub fn merge(self, other: Span) -> Span {
        Span {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }
}

impl std::fmt::Display for Span {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}..{}", self.start, self.end)
    }
}

/// Structured compile-time type error with source location.
#[derive(Debug, Clone)]
pub struct TypeError {
    pub message: String,
    pub span: Span,
    pub expected: Option<HlsType>,
    pub found: Option<HlsType>,
}

impl TypeError {
    pub fn new(message: impl Into<String>, span: Span) -> Self {
        Self {
            message: message.into(),
            span,
            expected: None,
            found: None,
        }
    }

    pub fn with_types(mut self, expected: HlsType, found: HlsType) -> Self {
        self.expected = Some(expected);
        self.found = Some(found);
        self
    }

    /// Format the error with source context (filename, line, column, snippet).
    pub fn format(&self, source: &str) -> String {
        let (line, col) = self.span.line_col(source);
        let source_line = source.lines().nth(line - 1).unwrap_or("");
        let mut msg = format!("error[E0308]: {}", self.message);
        msg.push_str(&format!("\n --> <hls>:{}:{}", line, col));
        msg.push_str("\n  |");
        msg.push_str(&format!("\n{:>3} | {}", line, source_line));
        msg.push_str("\n  |");
        if let (Some(expected), Some(found)) = (&self.expected, &self.found) {
            msg.push_str(&format!(
                "\n  = expected `{:?}`, found `{:?}`",
                expected, found
            ));
        }
        msg
    }
}

impl std::fmt::Display for TypeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for TypeError {}

/// Collection of type errors accumulated during checking.
#[derive(Debug, Default)]
pub struct TypeErrors {
    pub errors: Vec<TypeError>,
}

impl TypeErrors {
    pub fn push(&mut self, err: TypeError) {
        self.errors.push(err);
    }

    pub fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }

    /// Format all errors with source context.
    pub fn format_all(&self, source: &str) -> String {
        self.errors
            .iter()
            .map(|e| e.format(source))
            .collect::<Vec<_>>()
            .join("\n\n")
    }
}

// =============================================================================
// LIMITS FOR UNTRUSTED INPUT
// =============================================================================

/// Largest source text, in bytes, that [`Compiler::compile`] accepts.
pub const MAX_SOURCE_BYTES: usize = 262_144;

/// Maximum nesting depth the parser accepts. One level is consumed by each of:
/// a `!` or `-` prefix, a parenthesised expression, a list literal, an object
/// literal, the index of an `a[i]`, the branches of a `c ? a : b`, the
/// argument list of a call (including
/// `reason(...)`), a `list<...>` type, and an `element`/`if`/`fn`/`for`/`while`
/// block. Exceeding it is a parse failure.
///
/// Worst-case tree depth (see also [`MAX_CHAIN_OPERANDS`]). One expression
/// "level" is a full pass through the precedence ladder
/// `or -> and -> comparison -> additive -> multiplicative -> unary -> primary`.
/// Operator chains are parsed left-deep, so a chain of `C` operands adds
/// `C - 1` `BinOp` nodes on the path to its first operand, and the deepest
/// path runs through the first operand of every level. With `C = 20` that is
/// `19` (or) + `19` (and) + `1` (comparison, which does not chain) + `19`
/// (additive) + `19` (multiplicative) = `77` `BinOp` nodes per level, plus one
/// wrapper node (`UnaryOp`, `List`, `Object`, `Call` or `Reason`) for the
/// construct that opened the next nesting level, plus up to
/// [`MAX_POSTFIX_LINKS`] `Property` / `Index` nodes (a postfix chain is left
/// deep too) on the primary at the end of each level. The top-level
/// expression plus at most `N = 16` nested levels gives at most
/// `(N + 1) * (77 + 16) + N + 1 = 1598` nodes on any root-to-leaf path.
/// Statement blocks share the same counter, so they only lower the number of
/// expression levels available. Every pass (type inference, optimisation,
/// code generation, `Drop`) therefore recurses at most about 1.6 thousand
/// frames deep on parsed input.
pub const MAX_PARSE_NESTING: usize = 16;

/// Maximum number of `.name` / `[index]` links after one primary expression
/// (`a.b[0].c`). A longer chain is a parse failure, never silently truncated.
/// See [`MAX_PARSE_NESTING`] for the depth this implies.
pub const MAX_POSTFIX_LINKS: usize = 16;

/// Most arguments the compiler gives one host built-in call: the host's
/// `MAX_CALL_ARGS` (`spine-wasm`; a test in `spine-agent` keeps the two equal),
/// above which it ends the run. A list or object literal with more items is
/// built in chunks of this many and joined (see `compile_expr`), so it is not
/// a limit on the literal.
pub const MAX_HOST_CALL_ARGS: usize = 32;

/// Maximum number of pairs in one object literal. A literal is built in
/// chunks of `MAX_HOST_CALL_ARGS / 2` pairs, joined by the internal `$merge`
/// built-in, so this is a bound on the size of the program a literal makes and
/// not the host's call limit. A longer one is a parse failure.
pub const MAX_OBJECT_PAIRS: usize = 256;

/// Maximum number of operands in a single operator chain at one precedence
/// level (`a || b || ...`, `a && b && ...`, `a + b - ...`, `a * b / ...`).
/// A longer chain is a parse failure, never silently truncated. See
/// [`MAX_PARSE_NESTING`] for the depth this implies.
pub const MAX_CHAIN_OPERANDS: usize = 20;

/// Maximum number of `else if` links in one `if` chain. The chain is parsed in
/// a loop and takes no [`MAX_PARSE_NESTING`] level per link (each block of it
/// takes one level while it is parsed, as any block does), but the tree it
/// builds is the nested form `else { if .. { } else { if .. } }`, one `If` per
/// link, so the passes recurse that many frames deeper: at most
/// `MAX_ELSE_IF_LINKS` more per `if`, and the nesting limit bounds how many
/// chains are inside one another. A longer chain is a parse failure, never
/// silently truncated.
pub const MAX_ELSE_IF_LINKS: usize = 64;

/// Maximum depth of function-inlining recursion in the optimiser. Beyond it a
/// call is left as a call.
pub const MAX_INLINE_DEPTH: usize = 8;

/// Inlining is skipped when the callee body depth plus the deepest argument
/// would exceed this many tree levels, which keeps inlined trees shallow.
const MAX_INLINE_TREE_DEPTH: usize = 64;

// =============================================================================
// COMPILER STATE
// =============================================================================

/// Compiler context for tracking state during compilation
#[derive(Default)]
pub struct CompilerContext {
    /// Variable bindings: name -> (type, initial_value)
    pub variables: HashMap<String, (HlsType, HlsValue)>,
    /// Function definitions
    pub functions: HashMap<String, HlsFunction>,
    /// Current scope depth
    pub scope_depth: u32,
    /// Generated instructions
    pub instructions: Vec<Instruction>,
    /// String constants pool
    pub string_pool: Vec<String>,
    /// Parent element stack for nesting
    pub element_stack: Vec<u32>,
    /// Exported function entry points
    pub exported_functions: HashMap<String, usize>,
    /// Main render entry point
    pub render_start: usize,
    /// Required capabilities
    pub capabilities: Vec<String>,
    /// Work counter: compiled statements plus loop-unroll iterations. Bounded
    /// by `MAX_PROGRAM_INSTRUCTIONS`.
    pub work: usize,
    /// The last element id handed out; the first is 1. It belongs to one
    /// compile. It was a process-wide counter that each compile reset, so
    /// two compiles at once gave each other repeated and skipped ids.
    pub last_element_id: u32,
    /// Parameter count of every user function the program defines (found
    /// before code is generated, so a call may come before its definition).
    pub fn_arity: HashMap<String, usize>,
    /// Calls to a user function whose body is not generated yet: the index of
    /// the `CallTarget` placeholder and the callee, patched at the end.
    pub pending_calls: Vec<(usize, String)>,
    /// How many function bodies enclose the statement being compiled; 0 at
    /// the top level, where `return` ends the program.
    pub fn_depth: u32,
    /// The names that are local to the function being compiled: its
    /// parameters, every `let` and every `for` variable of its body (see
    /// [`Compiler::collect_locals`]). Empty at the top level, where every
    /// variable is global. A function nested in another gets its own set:
    /// there are no closures.
    pub locals: HashSet<String>,
    /// How many hidden `for` variables (`$for0`, `$for1`, ...) this
    /// compilation has handed out.
    pub for_counter: u32,
    /// Type checking only: the global variables a function body is checked
    /// against, `None` at the top level (where `variables` are the globals).
    /// A function nested in another starts from these, not from the locals of
    /// the function around it: there are no closures.
    pub globals: Option<HashMap<String, (HlsType, HlsValue)>>,
    /// The names of the functions an element's `on` line names; each gets a
    /// trampoline after the program (see [`Compiler::compile`]).
    pub handlers: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum HlsType {
    String,
    Number,
    Boolean,
    Element,
    List(Box<HlsType>),
    Object,
    Null,
    Any,
}

#[derive(Debug, Clone)]
pub enum HlsValue {
    String(String),
    Number(f64),
    Boolean(bool),
    List(Vec<HlsValue>),
    Object(HashMap<String, HlsValue>),
    Null,
}

#[derive(Debug, Clone)]
pub struct HlsFunction {
    pub name: String,
    pub params: Vec<(String, HlsType)>,
    pub body: Vec<HlsStatement>,
    pub return_type: HlsType,
}

// =============================================================================
// AST TYPES
// =============================================================================

#[derive(Debug, Clone)]
pub enum HlsStatement {
    /// Variable declaration: let name = value
    Let {
        name: String,
        value: HlsExpr,
        type_annotation: Option<HlsType>,
    },
    /// State declaration: state name = value
    State {
        name: String,
        initial: HlsExpr,
        type_annotation: Option<HlsType>,
    },
    /// Function definition: fn name(args) { body }
    FnDef {
        name: String,
        params: Vec<(String, HlsType)>,
        body: Vec<HlsStatement>,
        return_type: Option<HlsType>,
    },
    /// Element definition
    Element {
        tag: String,
        attributes: Vec<(String, HlsExpr)>,
        children: Vec<HlsStatement>,
        events: Vec<HlsEvent>,
    },
    /// Conditional: if condition { ... } else { ... }
    If {
        condition: HlsExpr,
        then_branch: Vec<HlsStatement>,
        else_branch: Option<Vec<HlsStatement>>,
    },
    /// Loop: for item in list { ... }
    For {
        item: String,
        list: HlsExpr,
        body: Vec<HlsStatement>,
    },
    /// While loop: while condition { ... }
    While {
        condition: HlsExpr,
        body: Vec<HlsStatement>,
    },
    /// Function call
    Call { name: String, args: Vec<HlsExpr> },
    /// Assignment: name = value
    Assign { name: String, value: HlsExpr },
    /// Text content
    Text(HlsExpr),
    /// Emit event
    Emit { event: String, payload: HlsExpr },
    /// Navigate to URL
    Navigate(HlsExpr),
    /// Search for query
    Search(HlsExpr),
    /// Store knowledge: remember(key, value)
    Remember {
        key: HlsExpr,
        value: HlsExpr,
        tags: Vec<String>,
    },
    /// Query knowledge: query_memory(query)
    QueryMemory {
        query: HlsExpr,
        tags: Vec<String>,
        limit: usize,
    },
    /// Return statement
    Return(Option<HlsExpr>),
    /// Comment (ignored in codegen)
    Comment(String),
    /// Capability declaration: capability name
    Capability(String),
}

#[derive(Debug, Clone)]
pub enum HlsExpr {
    /// String literal
    StringLit(String),
    /// Number literal
    NumberLit(f64),
    /// Boolean literal
    BoolLit(bool),
    /// Variable reference
    Var(String),
    /// Binary operation
    BinOp {
        left: Box<HlsExpr>,
        op: ProtocolBinOp,
        right: Box<HlsExpr>,
    },
    /// Unary operation
    UnaryOp {
        op: ProtocolUnaryOp,
        expr: Box<HlsExpr>,
    },
    /// Function call expression
    Call { name: String, args: Vec<HlsExpr> },
    /// Property access: obj.prop
    Property {
        object: Box<HlsExpr>,
        property: String,
    },
    /// Index access: arr[idx]
    Index {
        object: Box<HlsExpr>,
        index: Box<HlsExpr>,
    },
    /// List literal: [a, b, c]
    List(Vec<HlsExpr>),
    /// Object literal: { key: value, ... }
    Object(Vec<(String, HlsExpr)>),
    /// Reason about a query: reason(query)
    Reason(Box<HlsExpr>),
    /// Ternary: condition ? then : else
    Ternary {
        condition: Box<HlsExpr>,
        then_expr: Box<HlsExpr>,
        else_expr: Box<HlsExpr>,
    },
}

/// One `on EVENT HANDLER` line of an element body: when the host dispatches
/// `event_type` for the element it runs the top-level function `handler`.
#[derive(Debug, Clone)]
pub struct HlsEvent {
    pub event_type: String,
    /// The name of a top-level function that takes zero or one parameter.
    pub handler: String,
}

/// What the compiler puts before a handler's name in `exported_functions`:
/// `on:NAME` is the entry of a trampoline that takes the event payload as its
/// one argument, whatever the handler's own parameter count (the backend's
/// `EVENT_ENTRY_PREFIX`).
pub const EVENT_ENTRY_PREFIX: &str = "on:";

// =============================================================================
// COMPILER
// =============================================================================

pub struct Compiler;

impl Compiler {
    /// Compile HLS source to HLB binary
    pub fn compile(source: &str) -> anyhow::Result<SpineBinary> {
        if source.len() > MAX_SOURCE_BYTES {
            return Err(anyhow::anyhow!(
                "Source too large: {} bytes (limit {} bytes)",
                source.len(),
                MAX_SOURCE_BYTES
            ));
        }
        let mut ctx = CompilerContext::default();

        let statements = parse_source(source).map_err(|e| anyhow::anyhow!("{}", e))?;
        Self::check_handlers(&statements).map_err(|e| anyhow::anyhow!("{}", e))?;
        // Type checking pass
        let mut type_ctx = CompilerContext::default();
        for stmt in &statements {
            Self::check_types(&mut type_ctx, stmt)?;
        }

        // Optimization pass
        let optimized_statements = Self::optimize(statements);

        // Every user function is known before any code is generated, so a
        // call may come before its definition and still be checked.
        Self::collect_fn_arity(&optimized_statements, &mut ctx.fn_arity);

        // Compilation pass
        for stmt in optimized_statements {
            Self::compile_statement(&mut ctx, &stmt)?;
        }

        // Calls made before their callee was compiled get their target now.
        for (index, name) in std::mem::take(&mut ctx.pending_calls) {
            let target = *ctx.exported_functions.get(&name).ok_or_else(|| {
                anyhow::anyhow!("Function '{}' is called but never compiled", name)
            })?;
            ctx.instructions[index] = Instruction::CallTarget(target);
        }

        // A trampoline for each event handler, after the program, under
        // `on:NAME`. The backend pushes the event payload and calls the
        // trampoline, whatever the handler's parameter count: a handler with
        // a parameter finds the payload where a caller leaves an argument; a
        // handler with none has it dropped first. The handler's one return
        // value is popped after the call, so the trampoline's `Return` leaves
        // the value stack as it found it (minus the payload) and `render`
        // starts from a balanced stack. It is reached only by that call, so
        // (as for a function) a `Jump` goes over it.
        let mut handlers: Vec<String> = std::mem::take(&mut ctx.handlers).into_iter().collect();
        handlers.sort();
        for name in handlers {
            let target = *ctx
                .exported_functions
                .get(&name)
                .ok_or_else(|| anyhow::anyhow!("event handler '{}' was never compiled", name))?;
            let arity = ctx.fn_arity.get(&name).copied().unwrap_or(0);
            let jump_over_idx = ctx.instructions.len();
            ctx.instructions.push(Instruction::Jump(0)); // Placeholder
            let entry = ctx.instructions.len();
            if arity == 0 {
                ctx.instructions.push(Instruction::Pop);
            }
            ctx.instructions.push(Instruction::CallTarget(target));
            ctx.instructions.push(Instruction::Pop);
            ctx.instructions.push(Instruction::Return);
            let end_idx = ctx.instructions.len();
            ctx.instructions[jump_over_idx] = Instruction::Jump(end_idx);
            ctx.exported_functions
                .insert(format!("{EVENT_ENTRY_PREFIX}{name}"), entry);
        }

        // Set render_start to 'render' function if it exists, otherwise 0
        if let Some(&start) = ctx.exported_functions.get("render") {
            ctx.render_start = start;
        } else if let Some(&start) = ctx.exported_functions.get("App") {
            ctx.render_start = start;
        }

        Ok(SpineBinary {
            instructions: ctx.instructions,
            data: ctx.string_pool.join("\0").into_bytes(),
            render_start: ctx.render_start,
            exported_functions: ctx.exported_functions.into_iter().collect(),
            capabilities: ctx.capabilities,
        })
    }

    /// Count one unit of compile work and fail once it passes the program limit.
    fn charge_work(ctx: &mut CompilerContext) -> anyhow::Result<()> {
        ctx.work = ctx.work.saturating_add(1);
        if ctx.work > MAX_PROGRAM_INSTRUCTIONS {
            return Err(anyhow::anyhow!(
                "Program too large: compilation work exceeds {} units",
                MAX_PROGRAM_INSTRUCTIONS
            ));
        }
        Ok(())
    }

    /// Fail once the emitted instruction vector passes the program limit.
    fn check_instruction_limit(ctx: &CompilerContext) -> anyhow::Result<()> {
        if ctx.instructions.len() > MAX_PROGRAM_INSTRUCTIONS {
            return Err(anyhow::anyhow!(
                "Program too large: more than {} instructions",
                MAX_PROGRAM_INSTRUCTIONS
            ));
        }
        Ok(())
    }

    /// Record the parameter count of every function defined in `statements`,
    /// at any depth.
    fn collect_fn_arity(statements: &[HlsStatement], arity: &mut HashMap<String, usize>) {
        for stmt in statements {
            match stmt {
                HlsStatement::FnDef {
                    name, params, body, ..
                } => {
                    arity.insert(name.clone(), params.len());
                    Self::collect_fn_arity(body, arity);
                }
                HlsStatement::If {
                    then_branch,
                    else_branch,
                    ..
                } => {
                    Self::collect_fn_arity(then_branch, arity);
                    if let Some(else_stmts) = else_branch {
                        Self::collect_fn_arity(else_stmts, arity);
                    }
                }
                HlsStatement::For { body, .. } | HlsStatement::While { body, .. } => {
                    Self::collect_fn_arity(body, arity);
                }
                HlsStatement::Element { children, .. } => {
                    Self::collect_fn_arity(children, arity);
                }
                _ => {}
            }
        }
    }

    /// Check every `on EVENT HANDLER` of the program: the handler must be a
    /// function defined at the top level (directly in the program, not in a
    /// block or another function) that takes at most one parameter. The
    /// definition may come after the element. A function of the same name
    /// that is also defined nested is refused too: the two would share one
    /// export.
    fn check_handlers(statements: &[HlsStatement]) -> Result<(), String> {
        fn walk(
            statements: &[HlsStatement],
            direct: bool,
            nested: &mut HashSet<String>,
            used: &mut Vec<(String, String)>,
        ) {
            for stmt in statements {
                match stmt {
                    HlsStatement::FnDef { name, body, .. } => {
                        if !direct {
                            nested.insert(name.clone());
                        }
                        walk(body, false, nested, used);
                    }
                    HlsStatement::If {
                        then_branch,
                        else_branch,
                        ..
                    } => {
                        walk(then_branch, false, nested, used);
                        if let Some(else_stmts) = else_branch {
                            walk(else_stmts, false, nested, used);
                        }
                    }
                    HlsStatement::For { body, .. } | HlsStatement::While { body, .. } => {
                        walk(body, false, nested, used);
                    }
                    HlsStatement::Element {
                        children, events, ..
                    } => {
                        for event in events {
                            used.push((event.event_type.clone(), event.handler.clone()));
                        }
                        walk(children, false, nested, used);
                    }
                    _ => {}
                }
            }
        }

        let mut nested = HashSet::new();
        let mut used = Vec::new();
        walk(statements, true, &mut nested, &mut used);
        let top: HashMap<&str, usize> = statements
            .iter()
            .filter_map(|stmt| match stmt {
                HlsStatement::FnDef { name, params, .. } => Some((name.as_str(), params.len())),
                _ => None,
            })
            .collect();
        for (event, handler) in &used {
            if handler == "render" {
                return Err(format!(
                    "'render' cannot be an event handler (on {event} render); the backend runs render itself"
                ));
            }
            if nested.contains(handler) {
                return Err(format!(
                    "event handler '{handler}' is a nested function; a handler must be defined at the top level"
                ));
            }
            match top.get(handler.as_str()) {
                None => return Err(format!("unknown event handler '{handler}'")),
                Some(&n) if n > 1 => {
                    return Err(format!(
                        "event handler '{handler}' takes {n} parameters; a handler takes at most one (the event payload)"
                    ));
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// An item of an unrolled `for` that is copied into each read of the loop
    /// variable: a number, string or boolean literal. Anything else (a call, a
    /// variable, an operator, a list or object) is evaluated once per round.
    fn is_literal_item(expr: &HlsExpr) -> bool {
        matches!(
            expr,
            HlsExpr::NumberLit(_) | HlsExpr::StringLit(_) | HlsExpr::BoolLit(_)
        )
    }

    /// The local names of a function: its parameters, every `let` and every
    /// `for` variable in its body, found through `if`, `while`, `for` and
    /// element bodies but not into a nested `fn` (which has its own).
    fn collect_locals(params: &[(String, HlsType)], body: &[HlsStatement]) -> HashSet<String> {
        fn walk(statements: &[HlsStatement], names: &mut HashSet<String>) {
            for stmt in statements {
                match stmt {
                    HlsStatement::Let { name, .. } => {
                        names.insert(name.clone());
                    }
                    HlsStatement::For { item, body, .. } => {
                        names.insert(item.clone());
                        walk(body, names);
                    }
                    HlsStatement::While { body, .. } => walk(body, names),
                    HlsStatement::If {
                        then_branch,
                        else_branch,
                        ..
                    } => {
                        walk(then_branch, names);
                        if let Some(else_stmts) = else_branch {
                            walk(else_stmts, names);
                        }
                    }
                    HlsStatement::Element { children, .. } => walk(children, names),
                    _ => {}
                }
            }
        }
        let mut names: HashSet<String> = params.iter().map(|(p, _)| p.clone()).collect();
        walk(body, &mut names);
        names
    }

    /// Compile a call.
    ///
    /// A call to a user function pushes its arguments in order, then
    /// `CallTarget`. The callee pops them into its parameters and leaves one
    /// value (see the `FnDef` arm), which a call used as an expression keeps
    /// and a call used as a statement (`discard`) pops, so a statement leaves
    /// the value stack as it found it. A callee defined further on gets a
    /// placeholder target, patched when compilation ends. The number of
    /// arguments is checked here against the definition.
    ///
    /// Any other name is a host built-in (`Instruction::Call`). The host takes
    /// its `num_args` arguments off the stack and pushes exactly one result
    /// (null for a built-in with none), so it is the same as a user call: an
    /// expression keeps the result, a statement (`discard`) pops it.
    fn compile_call(
        ctx: &mut CompilerContext,
        name: &str,
        args: &[HlsExpr],
        discard: bool,
    ) -> anyhow::Result<()> {
        let arity = ctx.fn_arity.get(name).copied();
        if let Some(expected) = arity {
            if expected != args.len() {
                return Err(anyhow::anyhow!(
                    "Function '{}' expected {} arguments, found {}",
                    name,
                    expected,
                    args.len()
                ));
            }
        }
        for arg in args {
            Self::compile_expr(ctx, arg)?;
        }
        if arity.is_none() {
            ctx.instructions.push(Instruction::Call {
                name: name.to_string(),
                num_args: args.len(),
            });
            if discard {
                ctx.instructions.push(Instruction::Pop);
            }
            return Ok(());
        }
        match ctx.exported_functions.get(name) {
            Some(&target) => ctx.instructions.push(Instruction::CallTarget(target)),
            None => {
                ctx.pending_calls
                    .push((ctx.instructions.len(), name.to_string()));
                ctx.instructions.push(Instruction::CallTarget(0));
            }
        }
        if discard {
            ctx.instructions.push(Instruction::Pop);
        }
        Ok(())
    }

    fn compile_statement(ctx: &mut CompilerContext, stmt: &HlsStatement) -> anyhow::Result<()> {
        Self::charge_work(ctx)?;
        Self::check_instruction_limit(ctx)?;
        match stmt {
            HlsStatement::Element {
                tag,
                attributes,
                children,
                events,
            } => {
                ctx.last_element_id += 1;
                let id = ctx.last_element_id;
                ctx.instructions.push(Instruction::DefineElement {
                    id,
                    tag: tag.clone(),
                });

                // Compile attributes
                for (key, value) in attributes {
                    // Each attribute emits instructions, so it is work.
                    Self::charge_work(ctx)?;
                    Self::compile_expr(ctx, value)?;
                    ctx.instructions.push(Instruction::SetAttributeFromStack {
                        id,
                        key: key.clone(),
                    });
                }

                // Each `on EVENT HANDLER` is a string attribute `on:EVENT`
                // whose value is the handler's name, set the way `attribute`
                // sets one. The handler gets a trampoline at the end of
                // compilation (see `compile`).
                for event in events {
                    Self::charge_work(ctx)?;
                    ctx.instructions
                        .push(Instruction::Push(serde_json::Value::String(
                            event.handler.clone(),
                        )));
                    ctx.instructions.push(Instruction::SetAttributeFromStack {
                        id,
                        key: format!("on:{}", event.event_type),
                    });
                    ctx.handlers.insert(event.handler.clone());
                }

                // Add to parent if exists
                if let Some(&parent_id) = ctx.element_stack.last() {
                    ctx.instructions.push(Instruction::AddChild {
                        parent_id,
                        child_id: id,
                    });
                }

                // Push onto stack for children
                ctx.element_stack.push(id);

                // Compile children
                for child in children {
                    Self::compile_statement(ctx, child)?;
                }

                ctx.element_stack.pop();
            }

            // A text node inside an element is made the way any child element
            // is: it gets a compile-time id, is defined as a `text` element
            // whose `content` attribute is the value, and is attached with
            // `AddChild`. (`DefineTextFromStack` has the host choose the id,
            // so the compiler could not name the node to attach it.) A text
            // node outside every element has no parent and keeps
            // `DefineTextFromStack`.
            HlsStatement::Text(expr) => match ctx.element_stack.last().copied() {
                Some(parent_id) => {
                    ctx.last_element_id += 1;
                    let id = ctx.last_element_id;
                    ctx.instructions
                        .push(Instruction::Push(serde_json::Value::String(
                            "text".to_string(),
                        )));
                    ctx.instructions
                        .push(Instruction::DefineElementFromStack { id });
                    Self::compile_expr(ctx, expr)?;
                    ctx.instructions.push(Instruction::SetAttributeFromStack {
                        id,
                        key: "content".to_string(),
                    });
                    ctx.instructions.push(Instruction::AddChild {
                        parent_id,
                        child_id: id,
                    });
                }
                None => {
                    Self::compile_expr(ctx, expr)?;
                    ctx.instructions.push(Instruction::DefineTextFromStack);
                }
            },
            HlsStatement::Let { name, value, .. } => {
                Self::compile_expr(ctx, value)?;
                let store = if ctx.locals.contains(name) {
                    Instruction::StoreLocal(name.clone())
                } else {
                    Instruction::Store(name.clone())
                };
                ctx.instructions.push(store);
            }

            HlsStatement::State { name, initial, .. } => {
                Self::compile_expr(ctx, initial)?;
                ctx.instructions
                    .push(Instruction::DeclareStateFromStack { name: name.clone() });
            }

            // A function is `Jump(end); StoreLocal(last param) ..
            // StoreLocal(first param); body; [Push(null);] Return`, and
            // `exported_functions` records the first `StoreLocal` (or the
            // body, with no parameters).
            //
            // Calling convention: the caller pushes the arguments in order;
            // the callee pops them into its parameters, so the stores run in
            // reverse. Every call leaves exactly one value: `return EXPR`
            // pushes `EXPR`, and a function that ends without a `return` (or
            // `return` with no expression) pushes null before its `Return`.
            //
            // Scopes: the parameters, every `let` and every `for` variable of
            // the body are local to one call (`StoreLocal` / `LoadLocal`; the
            // backend gives each call a fresh frame). Any other name in the
            // body is global (`Store` / `Load`, `UpdateStateFromStack`). The
            // scope is the whole function, not a block, and a local shadows a
            // global of the same name throughout the body. A nested function
            // sees only its own locals and the globals.
            HlsStatement::FnDef {
                name, params, body, ..
            } => {
                if name == "render" && !params.is_empty() {
                    return Err(anyhow::anyhow!("render takes no parameters"));
                }
                let jump_over_idx = ctx.instructions.len();
                ctx.instructions.push(Instruction::Jump(0)); // Placeholder

                let func_start = ctx.instructions.len();
                ctx.exported_functions.insert(name.clone(), func_start);

                let fn_locals = Self::collect_locals(params, body);
                let outer_locals = std::mem::replace(&mut ctx.locals, fn_locals);

                for (param, _) in params.iter().rev() {
                    ctx.instructions
                        .push(Instruction::StoreLocal(param.clone()));
                }

                // Compile body
                ctx.fn_depth += 1;
                for stmt in body {
                    Self::compile_statement(ctx, stmt)?;
                }
                ctx.fn_depth -= 1;
                ctx.locals = outer_locals;
                // A body that ends in `return` has pushed its value already.
                // and its own `Return`.
                if !matches!(body.last(), Some(HlsStatement::Return(_))) {
                    ctx.instructions
                        .push(Instruction::Push(serde_json::Value::Null));
                    ctx.instructions.push(Instruction::Return);
                }

                let end_idx = ctx.instructions.len();
                ctx.instructions[jump_over_idx] = Instruction::Jump(end_idx);
            }

            HlsStatement::If {
                condition,
                then_branch,
                else_branch,
            } => {
                Self::compile_expr(ctx, condition)?;

                let jump_if_idx = ctx.instructions.len();
                ctx.instructions.push(Instruction::JumpIf(0)); // Placeholder

                // Else branch (if condition is false, we continue here)
                if let Some(else_stmts) = else_branch {
                    for stmt in else_stmts {
                        Self::compile_statement(ctx, stmt)?;
                    }
                }

                let jump_end_idx = ctx.instructions.len();
                ctx.instructions.push(Instruction::Jump(0)); // Placeholder

                // Then branch
                let then_start = ctx.instructions.len();
                for stmt in then_branch {
                    Self::compile_statement(ctx, stmt)?;
                }
                let end_idx = ctx.instructions.len();

                // Patch jumps
                ctx.instructions[jump_if_idx] = Instruction::JumpIf(then_start);
                ctx.instructions[jump_end_idx] = Instruction::Jump(end_idx);
            }

            HlsStatement::For { item, list, body } => {
                // If list is a literal list, we can unroll it. The loop
                // variable is not a variable of the program: each round the
                // body is copied with every read of it replaced by that
                // round's item (through `while`, nested `for`, `if` and
                // element bodies and every expression, but not into a nested
                // `fn`). So the body may not assign it or declare it again:
                // that would be a write to nothing, and a later read would
                // still see the item.
                if let HlsExpr::List(items) = list {
                    if Self::writes_name(body, item) {
                        return Err(anyhow::anyhow!(
                            "the loop variable '{}' is assigned or declared again inside its `for`; the loop is unrolled, so it is a fixed value in each round (use another variable)",
                            item
                        ));
                    }
                    // A literal number, string or boolean is copied into every
                    // read. Any other item is evaluated once per round into a
                    // hidden variable (`$for0`, `$for1`, ...: a name a program
                    // cannot write) and each read is a read of that variable,
                    // so a call runs once however many times the body reads
                    // the item, and what the body changes later does not
                    // change the item. The variable is a local inside a
                    // function (a recursive call has its own) and a global at
                    // the top level.
                    let hidden = if items.iter().all(Self::is_literal_item) {
                        None
                    } else {
                        let name = format!("$for{}", ctx.for_counter);
                        ctx.for_counter += 1;
                        Some(name)
                    };
                    for val in items {
                        // Every iteration counts, even when the body is empty.
                        Self::charge_work(ctx)?;
                        let replacement = match &hidden {
                            Some(name) if !Self::is_literal_item(val) => {
                                Self::compile_expr(ctx, val)?;
                                if ctx.fn_depth > 0 {
                                    ctx.locals.insert(name.clone());
                                    ctx.instructions.push(Instruction::StoreLocal(name.clone()));
                                } else {
                                    ctx.instructions.push(Instruction::Store(name.clone()));
                                }
                                HlsExpr::Var(name.clone())
                            }
                            _ => val.clone(),
                        };
                        // Substitute 'item' with the replacement in body
                        let mut param_map = HashMap::new();
                        param_map.insert(item.clone(), replacement);
                        let unrolled_body =
                            Self::substitute_params_internal(body.clone(), &param_map);
                        for stmt in unrolled_body {
                            Self::compile_statement(ctx, &stmt)?;
                        }
                    }
                } else {
                    // There is no iterator in the bytecode: only a literal list
                    // is unrolled. Anything else used to compile to nothing, so
                    // the body silently never ran.
                    return Err(anyhow::anyhow!(
                        "for over a list that is not a literal is not supported (loop variable '{}')",
                        item
                    ));
                }
            }

            HlsStatement::While { condition, body } => {
                let start_idx = ctx.instructions.len();
                Self::compile_expr(ctx, condition)?;

                let jump_out_idx = ctx.instructions.len();
                ctx.instructions.push(Instruction::JumpIfNot(0)); // Placeholder

                for stmt in body {
                    Self::compile_statement(ctx, stmt)?;
                }

                ctx.instructions.push(Instruction::Jump(start_idx));
                let end_idx = ctx.instructions.len();

                ctx.instructions[jump_out_idx] = Instruction::JumpIfNot(end_idx);
            }

            HlsStatement::Emit { event, payload } => {
                Self::compile_expr(ctx, payload)?;
                ctx.instructions.push(Instruction::EmitEventFromStack {
                    name: event.clone(),
                });
            }

            HlsStatement::Navigate(url_expr) => {
                Self::compile_expr(ctx, url_expr)?;
                ctx.instructions.push(Instruction::NavigateFromStack);
            }

            HlsStatement::Search(query_expr) => {
                Self::compile_expr(ctx, query_expr)?;
                ctx.instructions.push(Instruction::SearchFromStack);
            }

            HlsStatement::Remember { key, value, tags } => {
                Self::compile_expr(ctx, key)?;
                Self::compile_expr(ctx, value)?;
                ctx.instructions
                    .push(Instruction::StoreKnowledgeFromStack { tags: tags.clone() });
            }

            HlsStatement::QueryMemory { query, tags, limit } => {
                Self::compile_expr(ctx, query)?;
                ctx.instructions.push(Instruction::QueryKnowledgeFromStack {
                    tags: tags.clone(),
                    limit: *limit,
                });
            }

            HlsStatement::Assign { name, value } => {
                Self::compile_expr(ctx, value)?;
                // A local of the running function is assigned in its frame;
                // any other name is a global.
                let update = if ctx.locals.contains(name) {
                    Instruction::StoreLocal(name.clone())
                } else {
                    Instruction::UpdateStateFromStack { name: name.clone() }
                };
                ctx.instructions.push(update);
            }

            HlsStatement::Call { name, args } => {
                Self::compile_call(ctx, name, args, true)?;
            }

            // Inside a function a `return` leaves one value (null for a bare
            // `return`). At the top level it ends the program: the backend
            // ends it when `Return` finds no caller, whatever is on the stack.
            HlsStatement::Return(expr) => {
                match expr {
                    Some(e) => Self::compile_expr(ctx, e)?,
                    None if ctx.fn_depth > 0 => ctx
                        .instructions
                        .push(Instruction::Push(serde_json::Value::Null)),
                    None => {}
                }
                ctx.instructions.push(Instruction::Return);
            }

            HlsStatement::Comment(_) => {}

            HlsStatement::Capability(name) => {
                ctx.capabilities.push(name.clone());
            }
        }
        Self::check_instruction_limit(ctx)?;
        Ok(())
    }

    fn compile_expr(ctx: &mut CompilerContext, expr: &HlsExpr) -> anyhow::Result<()> {
        Self::check_instruction_limit(ctx)?;
        match expr {
            HlsExpr::StringLit(s) => {
                ctx.instructions
                    .push(Instruction::Push(serde_json::Value::String(s.clone())));
            }
            HlsExpr::NumberLit(n) => {
                ctx.instructions
                    .push(Instruction::Push(serde_json::json!(n)));
            }
            HlsExpr::BoolLit(b) => {
                ctx.instructions
                    .push(Instruction::Push(serde_json::Value::Bool(*b)));
            }
            HlsExpr::Var(name) => {
                let load = if ctx.locals.contains(name) {
                    Instruction::LoadLocal(name.clone())
                } else {
                    Instruction::Load(name.clone())
                };
                ctx.instructions.push(load);
            }
            HlsExpr::BinOp { left, op, right } => {
                Self::compile_expr(ctx, left)?;
                Self::compile_expr(ctx, right)?;
                ctx.instructions.push(Instruction::BinOp(*op));
            }
            HlsExpr::UnaryOp { op, expr } => {
                Self::compile_expr(ctx, expr)?;
                ctx.instructions.push(Instruction::UnaryOp(*op));
            }
            HlsExpr::Call { name, args } => {
                Self::compile_call(ctx, name, args, false)?;
            }
            // The host takes at most `MAX_HOST_CALL_ARGS` arguments in one
            // call, so a longer literal is built in chunks of that many
            // items, in source order, and each chunk after the first is
            // joined to what is built so far by the internal built-in
            // `$concat` (two lists, one list). `$` cannot start an
            // identifier, so the name cannot be called from source. A
            // literal that fits is the one `list` call it always was.
            HlsExpr::List(items) => {
                let chunks: Vec<&[HlsExpr]> = if items.len() <= MAX_HOST_CALL_ARGS {
                    vec![&items[..]]
                } else {
                    items.chunks(MAX_HOST_CALL_ARGS).collect()
                };
                for (n, chunk) in chunks.into_iter().enumerate() {
                    for item in chunk {
                        Self::compile_expr(ctx, item)?;
                    }
                    ctx.instructions.push(Instruction::Call {
                        name: "list".to_string(),
                        num_args: chunk.len(),
                    });
                    if n > 0 {
                        ctx.instructions.push(Instruction::Call {
                            name: "$concat".to_string(),
                            num_args: 2,
                        });
                    }
                }
            }
            // An object literal is the same: chunks of
            // `MAX_HOST_CALL_ARGS / 2` pairs, each an `object` call, joined
            // by the internal `$merge` (two objects, one object in which the
            // later object's keys win), so a repeated key keeps the last
            // value across chunks as it does inside one.
            HlsExpr::Object(props) => {
                let pairs_per_call = MAX_HOST_CALL_ARGS / 2;
                let chunks: Vec<&[(String, HlsExpr)]> = if props.len() <= pairs_per_call {
                    vec![&props[..]]
                } else {
                    props.chunks(pairs_per_call).collect()
                };
                for (n, chunk) in chunks.into_iter().enumerate() {
                    for (key, val) in chunk {
                        ctx.instructions
                            .push(Instruction::Push(serde_json::Value::String(key.clone())));
                        Self::compile_expr(ctx, val)?;
                    }
                    ctx.instructions.push(Instruction::Call {
                        name: "object".to_string(),
                        num_args: chunk.len() * 2,
                    });
                    if n > 0 {
                        ctx.instructions.push(Instruction::Call {
                            name: "$merge".to_string(),
                            num_args: 2,
                        });
                    }
                }
            }
            HlsExpr::Reason(query) => {
                Self::compile_expr(ctx, query)?;
                ctx.instructions.push(Instruction::Call {
                    name: "reason".to_string(),
                    num_args: 1,
                });
            }
            // `a.b` and `a[i]` are the host built-in `get(container, key)`;
            // like `list` and `object` above it is an `Instruction::Call`,
            // which is always a host call, so a user function named `get`
            // does not change what an access means.
            HlsExpr::Property { object, property } => {
                Self::compile_expr(ctx, object)?;
                ctx.instructions
                    .push(Instruction::Push(serde_json::Value::String(
                        property.clone(),
                    )));
                ctx.instructions.push(Instruction::Call {
                    name: "get".to_string(),
                    num_args: 2,
                });
            }
            HlsExpr::Index { object, index } => {
                Self::compile_expr(ctx, object)?;
                Self::compile_expr(ctx, index)?;
                ctx.instructions.push(Instruction::Call {
                    name: "get".to_string(),
                    num_args: 2,
                });
            }
            // `COND ? A : B` is jumps, as an `if` statement is, so only the
            // chosen branch runs: `cond; JumpIfNot(else); A; Jump(end);
            // else: B; end:`. Each branch leaves exactly one value, so the
            // value stack has one more entry at `end` whichever way it went;
            // the stack is the host's, so a jump target in the middle of an
            // expression is no problem for the backend's block splitting. The
            // condition is true by the host's `is_truthy`, as for `if`.
            HlsExpr::Ternary {
                condition,
                then_expr,
                else_expr,
            } => {
                Self::compile_expr(ctx, condition)?;
                let jump_else_idx = ctx.instructions.len();
                ctx.instructions.push(Instruction::JumpIfNot(0)); // Placeholder
                Self::compile_expr(ctx, then_expr)?;
                let jump_end_idx = ctx.instructions.len();
                ctx.instructions.push(Instruction::Jump(0)); // Placeholder
                let else_start = ctx.instructions.len();
                Self::compile_expr(ctx, else_expr)?;
                let end_idx = ctx.instructions.len();
                ctx.instructions[jump_else_idx] = Instruction::JumpIfNot(else_start);
                ctx.instructions[jump_end_idx] = Instruction::Jump(end_idx);
            }
        }
        Ok(())
    }

    fn eval_expr(ctx: &CompilerContext, expr: &HlsExpr) -> HlsValue {
        match expr {
            HlsExpr::StringLit(s) => HlsValue::String(s.clone()),
            HlsExpr::NumberLit(n) => HlsValue::Number(*n),
            HlsExpr::BoolLit(b) => HlsValue::Boolean(*b),
            HlsExpr::Var(name) => ctx
                .variables
                .get(name)
                .map(|(_, v)| v.clone())
                .unwrap_or(HlsValue::Null),
            HlsExpr::BinOp { left, op, right } => {
                let l = Self::eval_expr(ctx, left);
                let r = Self::eval_expr(ctx, right);
                Self::eval_binop(l, *op, r)
            }
            HlsExpr::UnaryOp { op, expr } => {
                let v = Self::eval_expr(ctx, expr);
                match op {
                    ProtocolUnaryOp::Not => match v {
                        HlsValue::Boolean(b) => HlsValue::Boolean(!b),
                        _ => HlsValue::Boolean(false),
                    },
                    ProtocolUnaryOp::Neg => match v {
                        HlsValue::Number(n) => HlsValue::Number(-n),
                        _ => HlsValue::Number(0.0),
                    },
                }
            }
            HlsExpr::List(items) => {
                HlsValue::List(items.iter().map(|e| Self::eval_expr(ctx, e)).collect())
            }
            HlsExpr::Ternary {
                condition,
                then_expr,
                else_expr,
            } => {
                let cond = Self::eval_expr(ctx, condition);
                let is_true = match cond {
                    HlsValue::Boolean(b) => b,
                    HlsValue::Number(n) => n != 0.0,
                    _ => false,
                };
                if is_true {
                    Self::eval_expr(ctx, then_expr)
                } else {
                    Self::eval_expr(ctx, else_expr)
                }
            }
            HlsExpr::Property { object, property } => {
                // Dead code: `expr_to_json` has no caller, and `compile_expr`
                // compiles a property access to the host call `get`. This
                // evaluator returns a placeholder string, not the property.
                let _obj = Self::eval_expr(ctx, object);
                HlsValue::String(format!("{{{}.{}}}", "obj", property))
            }
            HlsExpr::Index { object, index } => {
                let obj = Self::eval_expr(ctx, object);
                let idx = Self::eval_expr(ctx, index);
                match (obj, idx) {
                    (HlsValue::List(items), HlsValue::Number(n)) => {
                        items.get(n as usize).cloned().unwrap_or(HlsValue::Null)
                    }
                    _ => HlsValue::Null,
                }
            }
            HlsExpr::Object(pairs) => {
                let mut map = HashMap::new();
                for (k, v) in pairs {
                    map.insert(k.clone(), Self::eval_expr(ctx, v));
                }
                HlsValue::Object(map)
            }
            HlsExpr::Reason(_) => HlsValue::Null,
            HlsExpr::Call { name, args } => {
                // Built-in expression functions
                match name.as_str() {
                    "len" => {
                        if let Some(arg) = args.first() {
                            match Self::eval_expr(ctx, arg) {
                                HlsValue::List(items) => HlsValue::Number(items.len() as f64),
                                HlsValue::String(s) => HlsValue::Number(s.len() as f64),
                                _ => HlsValue::Number(0.0),
                            }
                        } else {
                            HlsValue::Number(0.0)
                        }
                    }
                    "str" => {
                        if let Some(arg) = args.first() {
                            HlsValue::String(Self::eval_expr_to_string(ctx, arg))
                        } else {
                            HlsValue::String(String::new())
                        }
                    }
                    "num" => {
                        if let Some(arg) = args.first() {
                            match Self::eval_expr(ctx, arg) {
                                HlsValue::Number(n) => HlsValue::Number(n),
                                HlsValue::String(s) => HlsValue::Number(s.parse().unwrap_or(0.0)),
                                HlsValue::Boolean(b) => HlsValue::Number(if b { 1.0 } else { 0.0 }),
                                _ => HlsValue::Number(0.0),
                            }
                        } else {
                            HlsValue::Number(0.0)
                        }
                    }
                    _ => HlsValue::Null,
                }
            }
        }
    }

    fn eval_binop(left: HlsValue, op: ProtocolBinOp, right: HlsValue) -> HlsValue {
        match op {
            ProtocolBinOp::Add => match (left, right) {
                (HlsValue::Number(l), HlsValue::Number(r)) => HlsValue::Number(l + r),
                (HlsValue::String(l), HlsValue::String(r)) => {
                    HlsValue::String(format!("{}{}", l, r))
                }
                _ => HlsValue::Null,
            },
            ProtocolBinOp::Sub => match (left, right) {
                (HlsValue::Number(l), HlsValue::Number(r)) => HlsValue::Number(l - r),
                _ => HlsValue::Null,
            },
            ProtocolBinOp::Mul => match (left, right) {
                (HlsValue::Number(l), HlsValue::Number(r)) => HlsValue::Number(l * r),
                _ => HlsValue::Null,
            },
            ProtocolBinOp::Div => match (left, right) {
                (HlsValue::Number(l), HlsValue::Number(r)) if r != 0.0 => HlsValue::Number(l / r),
                _ => HlsValue::Null,
            },
            ProtocolBinOp::Mod => match (left, right) {
                (HlsValue::Number(l), HlsValue::Number(r)) if r != 0.0 => HlsValue::Number(l % r),
                _ => HlsValue::Null,
            },
            ProtocolBinOp::Eq => HlsValue::Boolean(Self::values_equal(&left, &right)),
            ProtocolBinOp::Ne => HlsValue::Boolean(!Self::values_equal(&left, &right)),
            ProtocolBinOp::Lt => match (left, right) {
                (HlsValue::Number(l), HlsValue::Number(r)) => HlsValue::Boolean(l < r),
                _ => HlsValue::Boolean(false),
            },
            ProtocolBinOp::Le => match (left, right) {
                (HlsValue::Number(l), HlsValue::Number(r)) => HlsValue::Boolean(l <= r),
                _ => HlsValue::Boolean(false),
            },
            ProtocolBinOp::Gt => match (left, right) {
                (HlsValue::Number(l), HlsValue::Number(r)) => HlsValue::Boolean(l > r),
                _ => HlsValue::Boolean(false),
            },
            ProtocolBinOp::Ge => match (left, right) {
                (HlsValue::Number(l), HlsValue::Number(r)) => HlsValue::Boolean(l >= r),
                _ => HlsValue::Boolean(false),
            },
            ProtocolBinOp::And => match (left, right) {
                (HlsValue::Boolean(l), HlsValue::Boolean(r)) => HlsValue::Boolean(l && r),
                _ => HlsValue::Boolean(false),
            },
            ProtocolBinOp::Or => match (left, right) {
                (HlsValue::Boolean(l), HlsValue::Boolean(r)) => HlsValue::Boolean(l || r),
                _ => HlsValue::Boolean(false),
            },
            ProtocolBinOp::Concat => {
                let l = Self::value_to_string(&left);
                let r = Self::value_to_string(&right);
                HlsValue::String(format!("{}{}", l, r))
            }
        }
    }

    fn values_equal(a: &HlsValue, b: &HlsValue) -> bool {
        match (a, b) {
            (HlsValue::String(l), HlsValue::String(r)) => l == r,
            (HlsValue::Number(l), HlsValue::Number(r)) => (l - r).abs() < f64::EPSILON,
            (HlsValue::Boolean(l), HlsValue::Boolean(r)) => l == r,
            (HlsValue::Null, HlsValue::Null) => true,
            _ => false,
        }
    }

    fn eval_expr_to_string(ctx: &CompilerContext, expr: &HlsExpr) -> String {
        Self::value_to_string(&Self::eval_expr(ctx, expr))
    }

    fn value_to_string(val: &HlsValue) -> String {
        match val {
            HlsValue::String(s) => s.clone(),
            HlsValue::Number(n) => n.to_string(),
            HlsValue::Boolean(b) => b.to_string(),
            HlsValue::List(items) => {
                let items_str: Vec<String> = items.iter().map(Self::value_to_string).collect();
                format!("[{}]", items_str.join(", "))
            }
            HlsValue::Object(map) => {
                let pairs: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("{}: {}", k, Self::value_to_string(v)))
                    .collect();
                format!("{{{}}}", pairs.join(", "))
            }
            HlsValue::Null => "null".to_string(),
        }
    }

    fn infer_type(val: &HlsValue) -> HlsType {
        match val {
            HlsValue::String(_) => HlsType::String,
            HlsValue::Number(_) => HlsType::Number,
            HlsValue::Boolean(_) => HlsType::Boolean,
            HlsValue::List(items) => {
                if items.is_empty() {
                    HlsType::List(Box::new(HlsType::Any))
                } else {
                    let inner = Self::infer_type(&items[0]);
                    HlsType::List(Box::new(inner))
                }
            }
            HlsValue::Object(_) => HlsType::Object,
            HlsValue::Null => HlsType::Null,
        }
    }

    fn infer_expr_type(ctx: &CompilerContext, expr: &HlsExpr) -> anyhow::Result<HlsType> {
        match expr {
            HlsExpr::StringLit(_) => Ok(HlsType::String),
            HlsExpr::NumberLit(_) => Ok(HlsType::Number),
            HlsExpr::BoolLit(_) => Ok(HlsType::Boolean),
            HlsExpr::Var(name) => ctx
                .variables
                .get(name)
                .map(|(t, _)| t.clone())
                .ok_or_else(|| anyhow::anyhow!("Undefined variable '{}'", name)),
            HlsExpr::BinOp { left, op, right } => {
                let lt = Self::infer_expr_type(ctx, left)?;
                let rt = Self::infer_expr_type(ctx, right)?;
                match op {
                    // `+` is concatenation when both operands are strings
                    // (the host does the same at run time), and addition when
                    // both are numbers. A string with a number is an error:
                    // the host gives null for it, so the program is told to
                    // convert with `str(x)`. An operand of unknown (`Any`)
                    // type is accepted as before; one of them takes the type
                    // of the other, and two of them give an unknown type (they
                    // may be two strings at run time, and the next operator
                    // accepts `Any` wherever it accepts a number).
                    ProtocolBinOp::Add => match (&lt, &rt) {
                        (HlsType::String, HlsType::String)
                        | (HlsType::String, HlsType::Any)
                        | (HlsType::Any, HlsType::String) => Ok(HlsType::String),
                        (HlsType::String, HlsType::Number) | (HlsType::Number, HlsType::String) => {
                            Err(anyhow::anyhow!(
                                "`+` cannot add a string and a number; convert the number with str(x)"
                            ))
                        }
                        (HlsType::Any, HlsType::Any) => Ok(HlsType::Any),
                        (HlsType::Number, HlsType::Number)
                        | (HlsType::Number, HlsType::Any)
                        | (HlsType::Any, HlsType::Number) => Ok(HlsType::Number),
                        _ => Err(anyhow::anyhow!("Arithmetic operators require numbers")),
                    },
                    ProtocolBinOp::Sub
                    | ProtocolBinOp::Mul
                    | ProtocolBinOp::Div
                    | ProtocolBinOp::Mod => {
                        if (lt == HlsType::Number || lt == HlsType::Any)
                            && (rt == HlsType::Number || rt == HlsType::Any)
                        {
                            Ok(HlsType::Number)
                        } else {
                            Err(anyhow::anyhow!("Arithmetic operators require numbers"))
                        }
                    }
                    ProtocolBinOp::Eq
                    | ProtocolBinOp::Ne
                    | ProtocolBinOp::Lt
                    | ProtocolBinOp::Le
                    | ProtocolBinOp::Gt
                    | ProtocolBinOp::Ge => Ok(HlsType::Boolean),
                    ProtocolBinOp::And | ProtocolBinOp::Or => Ok(HlsType::Boolean),
                    ProtocolBinOp::Concat => Ok(HlsType::String),
                }
            }
            HlsExpr::UnaryOp { op, expr } => {
                let t = Self::infer_expr_type(ctx, expr)?;
                match op {
                    ProtocolUnaryOp::Not => Ok(HlsType::Boolean),
                    ProtocolUnaryOp::Neg => {
                        if t == HlsType::Number || t == HlsType::Any {
                            Ok(HlsType::Number)
                        } else {
                            Err(anyhow::anyhow!("Negation requires a number"))
                        }
                    }
                }
            }
            HlsExpr::List(items) => {
                if items.is_empty() {
                    Ok(HlsType::List(Box::new(HlsType::Any)))
                } else {
                    let inner = Self::infer_expr_type(ctx, &items[0])?;
                    Ok(HlsType::List(Box::new(inner)))
                }
            }
            HlsExpr::Object(pairs) => {
                for (_, v) in pairs {
                    Self::infer_expr_type(ctx, v)?;
                }
                Ok(HlsType::Object)
            }
            HlsExpr::Call { name, args: _ } => {
                if let Some(func) = ctx.functions.get(name) {
                    Ok(func.return_type.clone())
                } else {
                    // Built-ins
                    match name.as_str() {
                        "len" => Ok(HlsType::Number),
                        "str" => Ok(HlsType::String),
                        "num" => Ok(HlsType::Number),
                        _ => Ok(HlsType::Any),
                    }
                }
            }
            // An access yields `Any`: the item of a list literal is only
            // known by its first element, and a missing key or a bad index
            // is null at run time.
            HlsExpr::Property { object, .. } => {
                Self::infer_expr_type(ctx, object)?;
                Ok(HlsType::Any)
            }
            HlsExpr::Index { object, index } => {
                Self::infer_expr_type(ctx, object)?;
                Self::infer_expr_type(ctx, index)?;
                Ok(HlsType::Any)
            }
            // Every part is checked. The type is the branches' when they
            // agree and unknown (`Any`) when they do not: which one runs is
            // only known at run time.
            HlsExpr::Ternary {
                condition,
                then_expr,
                else_expr,
            } => {
                Self::infer_expr_type(ctx, condition)?;
                let then_type = Self::infer_expr_type(ctx, then_expr)?;
                let else_type = Self::infer_expr_type(ctx, else_expr)?;
                if then_type == else_type {
                    Ok(then_type)
                } else {
                    Ok(HlsType::Any)
                }
            }
            HlsExpr::Reason(expr) => Self::infer_expr_type(ctx, expr),
        }
    }

    /// Declare the locals of a function in its type-checking context, as code
    /// generation will see them: the scope is the whole body (see
    /// [`Compiler::collect_locals`]), so a name the function declares with
    /// `let` or `for` later is already its local when an earlier statement
    /// reads it, and shadows a global of that name. Every local starts as
    /// `Any` (it may be anything until its `let` is checked, which gives it its
    /// type); a parameter has its declared type from the start.
    fn declare_locals(
        fn_ctx: &mut CompilerContext,
        params: &[(String, HlsType)],
        body: &[HlsStatement],
    ) {
        for local in Self::collect_locals(params, body) {
            fn_ctx
                .variables
                .insert(local, (HlsType::Any, HlsValue::Null));
        }
        for (p_name, p_type) in params {
            fn_ctx
                .variables
                .insert(p_name.clone(), (p_type.clone(), HlsValue::Null));
        }
    }

    fn types_match(expected: &HlsType, actual: &HlsType) -> bool {
        match (expected, actual) {
            (HlsType::Any, _) | (_, HlsType::Any) => true,
            (HlsType::List(e), HlsType::List(a)) => Self::types_match(e, a),
            (e, a) => e == a,
        }
    }

    fn check_types(ctx: &mut CompilerContext, stmt: &HlsStatement) -> anyhow::Result<()> {
        match stmt {
            HlsStatement::Let {
                name,
                value,
                type_annotation,
            } => {
                let val_type = Self::infer_expr_type(ctx, value)?;
                let final_type = if let Some(annotated) = type_annotation {
                    if !Self::types_match(annotated, &val_type) {
                        return Err(anyhow::anyhow!(
                            "Type mismatch for variable '{}': expected {:?}, found {:?}",
                            name,
                            annotated,
                            val_type
                        ));
                    }
                    annotated.clone()
                } else {
                    val_type
                };
                ctx.variables
                    .insert(name.clone(), (final_type, HlsValue::Null));
            }
            HlsStatement::State {
                name,
                initial,
                type_annotation,
            } => {
                let val_type = Self::infer_expr_type(ctx, initial)?;
                let final_type = if let Some(annotated) = type_annotation {
                    if !Self::types_match(annotated, &val_type) {
                        return Err(anyhow::anyhow!(
                            "Type mismatch for state '{}': expected {:?}, found {:?}",
                            name,
                            annotated,
                            val_type
                        ));
                    }
                    annotated.clone()
                } else {
                    val_type
                };
                ctx.variables
                    .insert(name.clone(), (final_type, HlsValue::Null));
            }
            HlsStatement::Assign { name, value } => {
                let val_type = Self::infer_expr_type(ctx, value)?;
                if let Some((expected_type, _)) = ctx.variables.get(name) {
                    if !Self::types_match(expected_type, &val_type) {
                        return Err(anyhow::anyhow!(
                            "Type mismatch in assignment to '{}': expected {:?}, found {:?}",
                            name,
                            expected_type,
                            val_type
                        ));
                    }
                } else {
                    return Err(anyhow::anyhow!("Undefined variable '{}'", name));
                }
            }
            HlsStatement::FnDef {
                name,
                params,
                body,
                return_type,
            } => {
                let globals = ctx.globals.clone().unwrap_or_else(|| ctx.variables.clone());
                let mut fn_ctx = CompilerContext {
                    variables: globals.clone(),
                    functions: ctx.functions.clone(),
                    globals: Some(globals),
                    ..Default::default()
                };
                Self::declare_locals(&mut fn_ctx, params, body);

                let r_type = return_type.clone().unwrap_or(HlsType::Any);
                ctx.functions.insert(
                    name.clone(),
                    HlsFunction {
                        name: name.clone(),
                        params: params.clone(),
                        body: body.clone(),
                        return_type: r_type.clone(),
                    },
                );

                for s in body {
                    Self::check_types(&mut fn_ctx, s)?;
                }
            }
            HlsStatement::If {
                condition,
                then_branch,
                else_branch,
            } => {
                let _ = Self::infer_expr_type(ctx, condition)?;
                for s in then_branch {
                    Self::check_types(ctx, s)?;
                }
                if let Some(eb) = else_branch {
                    for s in eb {
                        Self::check_types(ctx, s)?;
                    }
                }
            }
            HlsStatement::For { item, list, body } => {
                let lt = Self::infer_expr_type(ctx, list)?;
                let inner_type = match lt {
                    HlsType::List(inner) => *inner,
                    _ => HlsType::Any,
                };
                ctx.variables
                    .insert(item.clone(), (inner_type, HlsValue::Null));
                for s in body {
                    Self::check_types(ctx, s)?;
                }
                ctx.variables.remove(item);
            }
            HlsStatement::Element {
                attributes,
                children,
                ..
            } => {
                for (_, value) in attributes {
                    let _ = Self::infer_expr_type(ctx, value)?;
                }
                for s in children {
                    Self::check_types(ctx, s)?;
                }
            }
            HlsStatement::Call { name, args } => {
                if let Some(func) = ctx.functions.get(name) {
                    if func.params.len() != args.len() {
                        return Err(anyhow::anyhow!(
                            "Function '{}' expected {} arguments, found {}",
                            name,
                            func.params.len(),
                            args.len()
                        ));
                    }
                    for (i, arg) in args.iter().enumerate() {
                        let arg_type = Self::infer_expr_type(ctx, arg)?;
                        if !Self::types_match(&func.params[i].1, &arg_type) {
                            return Err(anyhow::anyhow!("Type mismatch in call to '{}' for argument {}: expected {:?}, found {:?}", name, i, func.params[i].1, arg_type));
                        }
                    }
                }
            }
            HlsStatement::Emit { event: _, payload } => {
                let _ = Self::infer_expr_type(ctx, payload)?;
            }
            HlsStatement::Navigate(url_expr) => {
                let t = Self::infer_expr_type(ctx, url_expr)?;
                if t != HlsType::String && t != HlsType::Any {
                    return Err(anyhow::anyhow!("Navigate requires a string URL"));
                }
            }
            HlsStatement::Search(query_expr) => {
                let t = Self::infer_expr_type(ctx, query_expr)?;
                if t != HlsType::String && t != HlsType::Any {
                    return Err(anyhow::anyhow!("Search requires a string query"));
                }
            }
            HlsStatement::Return(Some(e)) => {
                let _ = Self::infer_expr_type(ctx, e)?;
            }
            HlsStatement::Return(None) | HlsStatement::Comment(_) | HlsStatement::Capability(_) => {
            }
            _ => {}
        }
        Ok(())
    }

    /// Perform type checking, collecting all errors instead of aborting on first.
    /// Returns a `TypeErrors` collection. If non-empty, compilation should fail.
    #[allow(clippy::only_used_in_recursion)]
    fn check_types_collect(
        ctx: &mut CompilerContext,
        stmt: &HlsStatement,
        source: &str,
        errors: &mut TypeErrors,
    ) {
        match stmt {
            HlsStatement::Let {
                name,
                value,
                type_annotation,
            } => match Self::infer_expr_type(ctx, value) {
                Ok(val_type) => {
                    let final_type = if let Some(annotated) = type_annotation {
                        if !Self::types_match(annotated, &val_type) {
                            errors.push(
                                TypeError::new(
                                    format!("type mismatch for variable '{}'", name),
                                    Span::default(),
                                )
                                .with_types(annotated.clone(), val_type.clone()),
                            );
                        }
                        annotated.clone()
                    } else {
                        val_type
                    };
                    ctx.variables
                        .insert(name.clone(), (final_type, HlsValue::Null));
                }
                Err(e) => {
                    errors.push(TypeError::new(e.to_string(), Span::default()));
                }
            },
            HlsStatement::State {
                name,
                initial,
                type_annotation,
            } => match Self::infer_expr_type(ctx, initial) {
                Ok(val_type) => {
                    let final_type = if let Some(annotated) = type_annotation {
                        if !Self::types_match(annotated, &val_type) {
                            errors.push(
                                TypeError::new(
                                    format!("type mismatch for state '{}'", name),
                                    Span::default(),
                                )
                                .with_types(annotated.clone(), val_type.clone()),
                            );
                        }
                        annotated.clone()
                    } else {
                        val_type
                    };
                    ctx.variables
                        .insert(name.clone(), (final_type, HlsValue::Null));
                }
                Err(e) => {
                    errors.push(TypeError::new(e.to_string(), Span::default()));
                }
            },
            HlsStatement::Assign { name, value } => match Self::infer_expr_type(ctx, value) {
                Ok(val_type) => {
                    if let Some((expected_type, _)) = ctx.variables.get(name) {
                        if !Self::types_match(expected_type, &val_type) {
                            errors.push(
                                TypeError::new(
                                    format!("type mismatch in assignment to '{}'", name),
                                    Span::default(),
                                )
                                .with_types(expected_type.clone(), val_type),
                            );
                        }
                    } else {
                        errors.push(TypeError::new(
                            format!("undefined variable '{}'", name),
                            Span::default(),
                        ));
                    }
                }
                Err(e) => {
                    errors.push(TypeError::new(e.to_string(), Span::default()));
                }
            },
            HlsStatement::FnDef {
                name,
                params,
                body,
                return_type,
            } => {
                let globals = ctx.globals.clone().unwrap_or_else(|| ctx.variables.clone());
                let mut fn_ctx = CompilerContext {
                    variables: globals.clone(),
                    functions: ctx.functions.clone(),
                    globals: Some(globals),
                    ..Default::default()
                };
                Self::declare_locals(&mut fn_ctx, params, body);
                let r_type = return_type.clone().unwrap_or(HlsType::Any);

                // Check return type consistency
                for s in body {
                    if let HlsStatement::Return(Some(ret_expr)) = s {
                        if let Ok(ret_type) = Self::infer_expr_type(&fn_ctx, ret_expr) {
                            if r_type != HlsType::Any && !Self::types_match(&r_type, &ret_type) {
                                errors.push(
                                    TypeError::new(
                                        format!("function '{}' return type mismatch", name),
                                        Span::default(),
                                    )
                                    .with_types(r_type.clone(), ret_type),
                                );
                            }
                        }
                    }
                }

                ctx.functions.insert(
                    name.clone(),
                    HlsFunction {
                        name: name.clone(),
                        params: params.clone(),
                        body: body.clone(),
                        return_type: r_type,
                    },
                );
                for s in body {
                    Self::check_types_collect(&mut fn_ctx, s, source, errors);
                }
            }
            HlsStatement::Call { name, args } => {
                if let Some(func) = ctx.functions.get(name) {
                    if func.params.len() != args.len() {
                        errors.push(TypeError::new(
                            format!(
                                "function '{}' expected {} arguments, found {}",
                                name,
                                func.params.len(),
                                args.len()
                            ),
                            Span::default(),
                        ));
                    } else {
                        for (i, arg) in args.iter().enumerate() {
                            if let Ok(arg_type) = Self::infer_expr_type(ctx, arg) {
                                if !Self::types_match(&func.params[i].1, &arg_type) {
                                    errors.push(
                                        TypeError::new(
                                            format!("argument {} of '{}' type mismatch", i, name),
                                            Span::default(),
                                        )
                                        .with_types(func.params[i].1.clone(), arg_type),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            HlsStatement::If {
                condition,
                then_branch,
                else_branch,
            } => {
                if let Err(e) = Self::infer_expr_type(ctx, condition) {
                    errors.push(TypeError::new(e.to_string(), Span::default()));
                }
                for s in then_branch {
                    Self::check_types_collect(ctx, s, source, errors);
                }
                if let Some(eb) = else_branch {
                    for s in eb {
                        Self::check_types_collect(ctx, s, source, errors);
                    }
                }
            }
            HlsStatement::For { item, list, body } => {
                let inner_type = match Self::infer_expr_type(ctx, list) {
                    Ok(HlsType::List(inner)) => *inner,
                    Ok(_) => HlsType::Any,
                    Err(e) => {
                        errors.push(TypeError::new(e.to_string(), Span::default()));
                        HlsType::Any
                    }
                };
                ctx.variables
                    .insert(item.clone(), (inner_type, HlsValue::Null));
                for s in body {
                    Self::check_types_collect(ctx, s, source, errors);
                }
                ctx.variables.remove(item);
            }
            HlsStatement::Element {
                attributes,
                children,
                ..
            } => {
                for (_, value) in attributes {
                    if let Err(e) = Self::infer_expr_type(ctx, value) {
                        errors.push(TypeError::new(e.to_string(), Span::default()));
                    }
                }
                for s in children {
                    Self::check_types_collect(ctx, s, source, errors);
                }
            }
            HlsStatement::Navigate(url_expr) => {
                if let Ok(t) = Self::infer_expr_type(ctx, url_expr) {
                    if t != HlsType::String && t != HlsType::Any {
                        errors.push(
                            TypeError::new("navigate requires a string URL", Span::default())
                                .with_types(HlsType::String, t),
                        );
                    }
                }
            }
            HlsStatement::Search(query_expr) => {
                if let Ok(t) = Self::infer_expr_type(ctx, query_expr) {
                    if t != HlsType::String && t != HlsType::Any {
                        errors.push(
                            TypeError::new("search requires a string query", Span::default())
                                .with_types(HlsType::String, t),
                        );
                    }
                }
            }
            // A `return` value is checked as `check_types` checks it, so an
            // undefined name in it is reported here too.
            HlsStatement::Return(Some(ret_expr)) => {
                if let Err(err) = Self::infer_expr_type(ctx, ret_expr) {
                    errors.push(TypeError::new(err.to_string(), Span::default()));
                }
            }
            _ => {}
        }
    }

    /// Public API: Type-check a source string, returning all errors at once.
    pub fn type_check(source: &str) -> Result<(), TypeErrors> {
        let parsed: Result<Vec<HlsStatement>, String> = if source.len() > MAX_SOURCE_BYTES {
            Err(format!(
                "source too large: {} bytes (limit {} bytes)",
                source.len(),
                MAX_SOURCE_BYTES
            ))
        } else {
            parse_source(source)
        };
        let statements = parsed.map_err(|e| {
            let mut errs = TypeErrors::default();
            errs.push(TypeError::new(
                format!("parse error: {}", e),
                Span::default(),
            ));
            errs
        })?;
        let mut ctx = CompilerContext::default();
        let mut errors = TypeErrors::default();
        if let Err(message) = Self::check_handlers(&statements) {
            errors.push(TypeError::new(message, Span::default()));
        }
        for stmt in &statements {
            Self::check_types_collect(&mut ctx, stmt, source, &mut errors);
        }
        if errors.has_errors() {
            Err(errors)
        } else {
            Ok(())
        }
    }

    fn optimize(statements: Vec<HlsStatement>) -> Vec<HlsStatement> {
        let mut st = OptState {
            depth: 0,
            budget: MAX_PROGRAM_INSTRUCTIONS,
            fn_depth: 0,
        };
        let mut functions = HashMap::new();
        // First pass: collect and optimize functions for inlining
        for stmt in &statements {
            if let HlsStatement::FnDef {
                name,
                params,
                body,
                return_type,
            } = stmt
            {
                // We need a temporary functions map for recursive functions, but for now let's just use empty
                let optimized_body =
                    Self::optimize_internal(body.clone(), &HashMap::new(), &mut st);
                functions.insert(
                    name.clone(),
                    HlsFunction {
                        name: name.clone(),
                        params: params.clone(),
                        body: optimized_body,
                        return_type: return_type.clone().unwrap_or(HlsType::Any),
                    },
                );
            }
        }

        let mut optimized = Vec::new();
        for stmt in statements {
            optimized.extend(Self::optimize_statement(stmt, &functions, &mut st));
        }
        optimized
    }

    /// Try to inline a call. Returns `None` (leave the call alone) when the
    /// inline depth, the global inline budget, or the tree-depth cap is hit.
    /// On success the budget is charged with an upper bound on the nodes the
    /// inlined copy can contain.
    fn try_charge_inline(
        st: &mut OptState,
        body_size: usize,
        body_depth: usize,
        args: &[HlsExpr],
    ) -> bool {
        if st.depth >= MAX_INLINE_DEPTH {
            return false;
        }
        let mut args_size = 0usize;
        let mut args_depth = 0usize;
        for a in args {
            let (s, d) = expr_metrics(a);
            args_size = args_size.saturating_add(s);
            args_depth = args_depth.max(d);
        }
        if body_depth.saturating_add(args_depth) > MAX_INLINE_TREE_DEPTH {
            return false;
        }
        // Each node of the body can be a parameter that is replaced by any
        // argument, so the copy has at most body_size * (1 + args_size) nodes.
        let cost = body_size.saturating_mul(args_size.saturating_add(1));
        if cost > st.budget {
            return false;
        }
        st.budget -= cost;
        true
    }

    fn optimize_statement(
        stmt: HlsStatement,
        functions: &HashMap<String, HlsFunction>,
        st: &mut OptState,
    ) -> Vec<HlsStatement> {
        match stmt {
            HlsStatement::FnDef {
                name,
                params,
                body,
                return_type,
            } => {
                st.fn_depth += 1;
                let body = Self::optimize_internal(body, functions, st);
                st.fn_depth -= 1;
                vec![HlsStatement::FnDef {
                    name,
                    params,
                    body,
                    return_type,
                }]
            }
            HlsStatement::Let {
                name,
                value,
                type_annotation,
            } => vec![HlsStatement::Let {
                name,
                value: Self::optimize_expr(value, functions, st),
                type_annotation,
            }],
            HlsStatement::State {
                name,
                initial,
                type_annotation,
            } => vec![HlsStatement::State {
                name,
                initial: Self::optimize_expr(initial, functions, st),
                type_annotation,
            }],
            HlsStatement::Assign { name, value } => vec![HlsStatement::Assign {
                name,
                value: Self::optimize_expr(value, functions, st),
            }],
            HlsStatement::If {
                condition,
                then_branch,
                else_branch,
            } => {
                let opt_cond = Self::optimize_expr(condition, functions, st);
                match opt_cond {
                    HlsExpr::BoolLit(true) => Self::optimize_internal(then_branch, functions, st),
                    HlsExpr::BoolLit(false) => else_branch
                        .map(|b| Self::optimize_internal(b, functions, st))
                        .unwrap_or_default(),
                    _ => vec![HlsStatement::If {
                        condition: opt_cond,
                        then_branch: Self::optimize_internal(then_branch, functions, st),
                        else_branch: else_branch.map(|b| Self::optimize_internal(b, functions, st)),
                    }],
                }
            }
            HlsStatement::For { item, list, body } => vec![HlsStatement::For {
                item,
                list: Self::optimize_expr(list, functions, st),
                body: Self::optimize_internal(body, functions, st),
            }],
            HlsStatement::While { condition, body } => {
                let opt_cond = Self::optimize_expr(condition, functions, st);
                match opt_cond {
                    HlsExpr::BoolLit(false) => vec![], // While false is dead code
                    _ => vec![HlsStatement::While {
                        condition: opt_cond,
                        body: Self::optimize_internal(body, functions, st),
                    }],
                }
            }
            HlsStatement::Element {
                tag,
                attributes,
                children,
                events,
            } => vec![HlsStatement::Element {
                tag,
                attributes: attributes
                    .into_iter()
                    .map(|(k, v)| (k, Self::optimize_expr(v, functions, st)))
                    .collect(),
                children: Self::optimize_internal(children, functions, st),
                events,
            }],
            HlsStatement::Text(expr) => {
                vec![HlsStatement::Text(Self::optimize_expr(expr, functions, st))]
            }
            HlsStatement::Call { name, args } => {
                // Inlining check
                // A call statement is inlined only where that is the same as
                // calling: the right number of arguments (otherwise the call
                // stays, and the compiler refuses it), and a body that has no
                // `return` (an inlined one would end the program or leave a
                // value), does not write to a parameter (which inlined is no
                // variable), and declares no local (`let` or `for`: inlined,
                // it would land in the caller's scope). It is inlined only at
                // the top level (`OptState::fn_depth`), where every name the
                // body reads or assigns that is not a parameter is a global
                // in the callee and in the caller alike.
                if let Some(func) = functions.get(&name).filter(|_| st.fn_depth == 0) {
                    if func.body.len() <= 3
                        && func.params.len() == args.len()
                        && !Self::blocks_inlining(&func.body, &func.params)
                    {
                        let mut body_size = 0usize;
                        let mut body_depth = 0usize;
                        for s in &func.body {
                            let (sz, d) = stmt_metrics(s);
                            body_size = body_size.saturating_add(sz);
                            body_depth = body_depth.max(d);
                        }
                        if Self::try_charge_inline(st, body_size, body_depth, &args) {
                            // Inline small function
                            let mut inlined = Vec::new();
                            // Map params to args
                            let mut param_map = HashMap::new();
                            for (i, (p_name, _)) in func.params.iter().enumerate() {
                                if i < args.len() {
                                    param_map.insert(p_name.clone(), args[i].clone());
                                }
                            }

                            for s in &func.body {
                                inlined.extend(Self::substitute_params_stmt(s.clone(), &param_map));
                            }
                            st.depth += 1;
                            let result = Self::optimize_internal(inlined, functions, st);
                            st.depth -= 1;
                            return result;
                        }
                    }
                }
                vec![HlsStatement::Call {
                    name,
                    args: args
                        .into_iter()
                        .map(|a| Self::optimize_expr(a, functions, st))
                        .collect(),
                }]
            }
            HlsStatement::Emit { event, payload } => vec![HlsStatement::Emit {
                event,
                payload: Self::optimize_expr(payload, functions, st),
            }],
            HlsStatement::Navigate(url_expr) => vec![HlsStatement::Navigate(Self::optimize_expr(
                url_expr, functions, st,
            ))],
            HlsStatement::Search(query_expr) => vec![HlsStatement::Search(Self::optimize_expr(
                query_expr, functions, st,
            ))],
            HlsStatement::Remember { key, value, tags } => vec![HlsStatement::Remember {
                key: Self::optimize_expr(key, functions, st),
                value: Self::optimize_expr(value, functions, st),
                tags,
            }],
            HlsStatement::QueryMemory { query, tags, limit } => vec![HlsStatement::QueryMemory {
                query: Self::optimize_expr(query, functions, st),
                tags,
                limit,
            }],
            HlsStatement::Return(expr) => vec![HlsStatement::Return(
                expr.map(|e| Self::optimize_expr(e, functions, st)),
            )],
            HlsStatement::Comment(_) => vec![], // Strip comments in optimization
            HlsStatement::Capability(name) => vec![HlsStatement::Capability(name)],
        }
    }

    /// True when `body` assigns `name` or declares it with `let`, in any
    /// block of it (`if`, `while`, element bodies, and a nested
    /// `for` unless that `for` has `name` as its own variable, which shadows
    /// the outer one) but not in a nested `fn`, which has its own scope.
    fn writes_name(body: &[HlsStatement], name: &str) -> bool {
        body.iter().any(|stmt| match stmt {
            HlsStatement::Assign { name: n, .. } | HlsStatement::Let { name: n, .. } => n == name,
            HlsStatement::If {
                then_branch,
                else_branch,
                ..
            } => {
                Self::writes_name(then_branch, name)
                    || else_branch
                        .as_ref()
                        .is_some_and(|b| Self::writes_name(b, name))
            }
            HlsStatement::While { body, .. } => Self::writes_name(body, name),
            HlsStatement::For { item, body, .. } => item != name && Self::writes_name(body, name),
            HlsStatement::Element { children, .. } => Self::writes_name(children, name),
            _ => false,
        })
    }

    /// True when a call statement to a function with this `body` must stay a
    /// call: the body has a `return` or a nested function definition, declares
    /// a local (any `let` or `for`), assigns one of its `params`, or has a
    /// `while`. Inlining puts each argument expression in place of every use
    /// of its parameter, so a use inside a loop would evaluate the argument
    /// once per round (and see what the loop changed), where a call evaluates
    /// it once, before the body runs. Substitution does reach into a `while`
    /// (it must, for a `for` variable), so the loop is what stops the inlining.
    fn blocks_inlining(body: &[HlsStatement], params: &[(String, HlsType)]) -> bool {
        let is_param = |name: &String| params.iter().any(|(p, _)| p == name);
        body.iter().any(|stmt| match stmt {
            HlsStatement::Return(_) | HlsStatement::FnDef { .. } => true,
            HlsStatement::Let { .. } | HlsStatement::For { .. } => true,
            HlsStatement::While { .. } => true,
            HlsStatement::Assign { name, .. } => is_param(name),
            HlsStatement::If {
                then_branch,
                else_branch,
                ..
            } => {
                Self::blocks_inlining(then_branch, params)
                    || else_branch
                        .as_ref()
                        .is_some_and(|b| Self::blocks_inlining(b, params))
            }
            HlsStatement::Element { children, .. } => Self::blocks_inlining(children, params),
            _ => false,
        })
    }

    fn optimize_internal(
        statements: Vec<HlsStatement>,
        functions: &HashMap<String, HlsFunction>,
        st: &mut OptState,
    ) -> Vec<HlsStatement> {
        let mut optimized = Vec::new();
        for stmt in statements {
            optimized.extend(Self::optimize_statement(stmt, functions, st));
        }
        optimized
    }

    fn optimize_expr(
        expr: HlsExpr,
        functions: &HashMap<String, HlsFunction>,
        st: &mut OptState,
    ) -> HlsExpr {
        match expr {
            HlsExpr::Call { name, args } => {
                // Inlining check for expressions
                if let Some(func) = functions.get(&name).filter(|_| st.fn_depth == 0) {
                    if func.body.len() == 1 && func.params.len() == args.len() {
                        if let HlsStatement::Return(Some(ret_expr)) = &func.body[0] {
                            let (body_size, body_depth) = expr_metrics(ret_expr);
                            if Self::try_charge_inline(st, body_size, body_depth, &args) {
                                // Map params to args
                                let mut param_map = HashMap::new();
                                for (i, (p_name, _)) in func.params.iter().enumerate() {
                                    if i < args.len() {
                                        param_map.insert(p_name.clone(), args[i].clone());
                                    }
                                }
                                let inlined =
                                    Self::substitute_params_expr(ret_expr.clone(), &param_map);
                                st.depth += 1;
                                let result = Self::optimize_expr(inlined, functions, st);
                                st.depth -= 1;
                                return result;
                            }
                        }
                    }
                }
                HlsExpr::Call {
                    name,
                    args: args
                        .into_iter()
                        .map(|a| Self::optimize_expr(a, functions, st))
                        .collect(),
                }
            }
            HlsExpr::BinOp { left, op, right } => {
                let l = Self::optimize_expr(*left, functions, st);
                let r = Self::optimize_expr(*right, functions, st);

                // Constant folding
                match (l, op, r) {
                    (HlsExpr::NumberLit(a), ProtocolBinOp::Add, HlsExpr::NumberLit(b)) => {
                        HlsExpr::NumberLit(a + b)
                    }
                    // Two string literals join into one. This cannot make
                    // the program bigger: the new literal has exactly the
                    // bytes of the two it replaces, and those are already
                    // in the tree (counted by the source limit, or by the
                    // inliner's node budget when they were copied in), so
                    // folding never grows what the later passes hold. The
                    // host applies its own size cap to a pushed value.
                    (HlsExpr::StringLit(a), ProtocolBinOp::Add, HlsExpr::StringLit(b)) => {
                        HlsExpr::StringLit(format!("{}{}", a, b))
                    }
                    (HlsExpr::NumberLit(a), ProtocolBinOp::Sub, HlsExpr::NumberLit(b)) => {
                        HlsExpr::NumberLit(a - b)
                    }
                    (HlsExpr::NumberLit(a), ProtocolBinOp::Mul, HlsExpr::NumberLit(b)) => {
                        HlsExpr::NumberLit(a * b)
                    }
                    // A zero divisor is not folded: the result is null at run
                    // time, as in `eval_binop` and in the backend. A folded
                    // `inf` or `NaN` would still take part in later folds
                    // (`1 / 0 > 5` would become true).
                    (HlsExpr::NumberLit(a), ProtocolBinOp::Div, HlsExpr::NumberLit(b))
                        if b != 0.0 =>
                    {
                        HlsExpr::NumberLit(a / b)
                    }
                    (HlsExpr::NumberLit(a), ProtocolBinOp::Mod, HlsExpr::NumberLit(b))
                        if b != 0.0 =>
                    {
                        HlsExpr::NumberLit(a % b)
                    }

                    (HlsExpr::BoolLit(a), ProtocolBinOp::And, HlsExpr::BoolLit(b)) => {
                        HlsExpr::BoolLit(a && b)
                    }
                    (HlsExpr::BoolLit(a), ProtocolBinOp::Or, HlsExpr::BoolLit(b)) => {
                        HlsExpr::BoolLit(a || b)
                    }

                    (HlsExpr::StringLit(a), ProtocolBinOp::Concat, HlsExpr::StringLit(b)) => {
                        HlsExpr::StringLit(format!("{}{}", a, b))
                    }

                    (HlsExpr::NumberLit(a), ProtocolBinOp::Eq, HlsExpr::NumberLit(b)) => {
                        HlsExpr::BoolLit(a == b)
                    }
                    (HlsExpr::NumberLit(a), ProtocolBinOp::Ne, HlsExpr::NumberLit(b)) => {
                        HlsExpr::BoolLit(a != b)
                    }
                    (HlsExpr::NumberLit(a), ProtocolBinOp::Lt, HlsExpr::NumberLit(b)) => {
                        HlsExpr::BoolLit(a < b)
                    }
                    (HlsExpr::NumberLit(a), ProtocolBinOp::Le, HlsExpr::NumberLit(b)) => {
                        HlsExpr::BoolLit(a <= b)
                    }
                    (HlsExpr::NumberLit(a), ProtocolBinOp::Gt, HlsExpr::NumberLit(b)) => {
                        HlsExpr::BoolLit(a > b)
                    }
                    (HlsExpr::NumberLit(a), ProtocolBinOp::Ge, HlsExpr::NumberLit(b)) => {
                        HlsExpr::BoolLit(a >= b)
                    }

                    (l, op, r) => HlsExpr::BinOp {
                        left: Box::new(l),
                        op,
                        right: Box::new(r),
                    },
                }
            }
            HlsExpr::UnaryOp { op, expr } => {
                let e = Self::optimize_expr(*expr, functions, st);
                match (op, e) {
                    (ProtocolUnaryOp::Not, HlsExpr::BoolLit(b)) => HlsExpr::BoolLit(!b),
                    (ProtocolUnaryOp::Neg, HlsExpr::NumberLit(n)) => HlsExpr::NumberLit(-n),
                    (op, e) => HlsExpr::UnaryOp {
                        op,
                        expr: Box::new(e),
                    },
                }
            }
            HlsExpr::Ternary {
                condition,
                then_expr,
                else_expr,
            } => {
                // A constant condition picks its branch now, by the host's
                // truthiness (false, 0 and "" are false; see `is_truthy`),
                // and the other branch is dropped unevaluated, as at run time.
                let cond = Self::optimize_expr(*condition, functions, st);
                match cond {
                    HlsExpr::BoolLit(true) => Self::optimize_expr(*then_expr, functions, st),
                    HlsExpr::BoolLit(false) => Self::optimize_expr(*else_expr, functions, st),
                    HlsExpr::NumberLit(n) if n != 0.0 => {
                        Self::optimize_expr(*then_expr, functions, st)
                    }
                    HlsExpr::NumberLit(_) => Self::optimize_expr(*else_expr, functions, st),
                    HlsExpr::StringLit(s) if !s.is_empty() => {
                        Self::optimize_expr(*then_expr, functions, st)
                    }
                    HlsExpr::StringLit(_) => Self::optimize_expr(*else_expr, functions, st),
                    _ => HlsExpr::Ternary {
                        condition: Box::new(cond),
                        then_expr: Box::new(Self::optimize_expr(*then_expr, functions, st)),
                        else_expr: Box::new(Self::optimize_expr(*else_expr, functions, st)),
                    },
                }
            }
            HlsExpr::List(items) => HlsExpr::List(
                items
                    .into_iter()
                    .map(|i| Self::optimize_expr(i, functions, st))
                    .collect(),
            ),
            HlsExpr::Object(pairs) => HlsExpr::Object(
                pairs
                    .into_iter()
                    .map(|(k, v)| (k, Self::optimize_expr(v, functions, st)))
                    .collect(),
            ),
            HlsExpr::Property { object, property } => HlsExpr::Property {
                object: Box::new(Self::optimize_expr(*object, functions, st)),
                property,
            },
            HlsExpr::Index { object, index } => HlsExpr::Index {
                object: Box::new(Self::optimize_expr(*object, functions, st)),
                index: Box::new(Self::optimize_expr(*index, functions, st)),
            },
            HlsExpr::Reason(query) => {
                HlsExpr::Reason(Box::new(Self::optimize_expr(*query, functions, st)))
            }
            _ => expr,
        }
    }

    fn substitute_params_internal(
        statements: Vec<HlsStatement>,
        param_map: &HashMap<String, HlsExpr>,
    ) -> Vec<HlsStatement> {
        let mut substituted = Vec::new();
        for stmt in statements {
            substituted.extend(Self::substitute_params_stmt(stmt, param_map));
        }
        substituted
    }

    fn substitute_params_stmt(
        stmt: HlsStatement,
        param_map: &HashMap<String, HlsExpr>,
    ) -> Vec<HlsStatement> {
        match stmt {
            HlsStatement::Let {
                name,
                value,
                type_annotation,
            } => vec![HlsStatement::Let {
                name,
                value: Self::substitute_params_expr(value, param_map),
                type_annotation,
            }],
            HlsStatement::Assign { name, value } => vec![HlsStatement::Assign {
                name,
                value: Self::substitute_params_expr(value, param_map),
            }],
            HlsStatement::If {
                condition,
                then_branch,
                else_branch,
            } => vec![HlsStatement::If {
                condition: Self::substitute_params_expr(condition, param_map),
                then_branch: then_branch
                    .into_iter()
                    .flat_map(|s| Self::substitute_params_stmt(s, param_map))
                    .collect(),
                else_branch: else_branch.map(|b| {
                    b.into_iter()
                        .flat_map(|s| Self::substitute_params_stmt(s, param_map))
                        .collect()
                }),
            }],
            HlsStatement::Call { name, args } => vec![HlsStatement::Call {
                name,
                args: args
                    .into_iter()
                    .map(|a| Self::substitute_params_expr(a, param_map))
                    .collect(),
            }],
            HlsStatement::Text(expr) => vec![HlsStatement::Text(Self::substitute_params_expr(
                expr, param_map,
            ))],
            HlsStatement::Emit { event, payload } => vec![HlsStatement::Emit {
                event,
                payload: Self::substitute_params_expr(payload, param_map),
            }],
            HlsStatement::Navigate(url_expr) => vec![HlsStatement::Navigate(
                Self::substitute_params_expr(url_expr, param_map),
            )],
            HlsStatement::Search(query_expr) => vec![HlsStatement::Search(
                Self::substitute_params_expr(query_expr, param_map),
            )],
            HlsStatement::Remember { key, value, tags } => vec![HlsStatement::Remember {
                key: Self::substitute_params_expr(key, param_map),
                value: Self::substitute_params_expr(value, param_map),
                tags,
            }],
            HlsStatement::QueryMemory { query, tags, limit } => vec![HlsStatement::QueryMemory {
                query: Self::substitute_params_expr(query, param_map),
                tags,
                limit,
            }],
            HlsStatement::Return(expr) => vec![HlsStatement::Return(
                expr.map(|e| Self::substitute_params_expr(e, param_map)),
            )],
            HlsStatement::Capability(name) => vec![HlsStatement::Capability(name)],
            HlsStatement::State {
                name,
                initial,
                type_annotation,
            } => vec![HlsStatement::State {
                name,
                initial: Self::substitute_params_expr(initial, param_map),
                type_annotation,
            }],
            HlsStatement::While { condition, body } => vec![HlsStatement::While {
                condition: Self::substitute_params_expr(condition, param_map),
                body: Self::substitute_params_internal(body, param_map),
            }],
            // The list is outside the inner loop, so it is substituted with
            // the whole map. The body is not: an inner `for` over the same
            // name declares a new variable, so inside it the name is the
            // inner one (which that loop's own unrolling substitutes) and an
            // outer value must not replace it.
            HlsStatement::For { item, list, body } => {
                let list = Self::substitute_params_expr(list, param_map);
                let body = if param_map.contains_key(&item) {
                    let mut inner = param_map.clone();
                    inner.remove(&item);
                    Self::substitute_params_internal(body, &inner)
                } else {
                    Self::substitute_params_internal(body, param_map)
                };
                vec![HlsStatement::For { item, list, body }]
            }
            // A nested `fn` is not entered: it has no closure over the
            // enclosing function's variables (a loop variable included), so
            // its body is left as written.
            HlsStatement::FnDef { .. } => vec![stmt],
            HlsStatement::Element {
                tag,
                attributes,
                children,
                events,
            } => vec![HlsStatement::Element {
                tag,
                attributes: attributes
                    .into_iter()
                    .map(|(k, v)| (k, Self::substitute_params_expr(v, param_map)))
                    .collect(),
                children: children
                    .into_iter()
                    .flat_map(|s| Self::substitute_params_stmt(s, param_map))
                    .collect(),
                events,
            }],
            _ => vec![stmt],
        }
    }

    fn substitute_params_expr(expr: HlsExpr, param_map: &HashMap<String, HlsExpr>) -> HlsExpr {
        match expr {
            HlsExpr::Var(name) => {
                if let Some(sub) = param_map.get(&name) {
                    sub.clone()
                } else {
                    HlsExpr::Var(name)
                }
            }
            HlsExpr::BinOp { left, op, right } => HlsExpr::BinOp {
                left: Box::new(Self::substitute_params_expr(*left, param_map)),
                op,
                right: Box::new(Self::substitute_params_expr(*right, param_map)),
            },
            HlsExpr::UnaryOp { op, expr } => HlsExpr::UnaryOp {
                op,
                expr: Box::new(Self::substitute_params_expr(*expr, param_map)),
            },
            HlsExpr::Call { name, args } => HlsExpr::Call {
                name,
                args: args
                    .into_iter()
                    .map(|a| Self::substitute_params_expr(a, param_map))
                    .collect(),
            },
            HlsExpr::Ternary {
                condition,
                then_expr,
                else_expr,
            } => HlsExpr::Ternary {
                condition: Box::new(Self::substitute_params_expr(*condition, param_map)),
                then_expr: Box::new(Self::substitute_params_expr(*then_expr, param_map)),
                else_expr: Box::new(Self::substitute_params_expr(*else_expr, param_map)),
            },
            HlsExpr::List(items) => HlsExpr::List(
                items
                    .into_iter()
                    .map(|i| Self::substitute_params_expr(i, param_map))
                    .collect(),
            ),
            HlsExpr::Object(pairs) => HlsExpr::Object(
                pairs
                    .into_iter()
                    .map(|(k, v)| (k, Self::substitute_params_expr(v, param_map)))
                    .collect(),
            ),
            HlsExpr::Property { object, property } => HlsExpr::Property {
                object: Box::new(Self::substitute_params_expr(*object, param_map)),
                property,
            },
            HlsExpr::Index { object, index } => HlsExpr::Index {
                object: Box::new(Self::substitute_params_expr(*object, param_map)),
                index: Box::new(Self::substitute_params_expr(*index, param_map)),
            },
            HlsExpr::Reason(query) => {
                HlsExpr::Reason(Box::new(Self::substitute_params_expr(*query, param_map)))
            }
            _ => expr,
        }
    }

    fn expr_to_json(ctx: &CompilerContext, expr: &HlsExpr) -> serde_json::Value {
        Self::value_to_json(&Self::eval_expr(ctx, expr))
    }

    fn value_to_json(val: &HlsValue) -> serde_json::Value {
        match val {
            HlsValue::String(s) => serde_json::Value::String(s.clone()),
            HlsValue::Number(n) => serde_json::json!(n),
            HlsValue::Boolean(b) => serde_json::Value::Bool(*b),
            HlsValue::List(items) => {
                let json_items: Vec<serde_json::Value> =
                    items.iter().map(Self::value_to_json).collect();
                serde_json::Value::Array(json_items)
            }
            HlsValue::Object(map) => {
                let mut json_obj = serde_json::Map::new();
                for (k, v) in map {
                    json_obj.insert(k.clone(), Self::value_to_json(v));
                }
                serde_json::Value::Object(json_obj)
            }
            HlsValue::Null => serde_json::Value::Null,
        }
    }
}

// =============================================================================
// OPTIMIZER SUPPORT
// =============================================================================

/// Mutable state threaded through the optimiser to bound inlining.
struct OptState {
    /// Current inline nesting depth (calls being inlined inside calls).
    depth: usize,
    /// Remaining AST nodes the optimiser may add by inlining.
    budget: usize,
    /// How many function bodies enclose the code being optimised. A call is
    /// inlined only at the top level (0): inlined into a function, the
    /// callee's names would resolve against the caller's locals, so a global
    /// the callee reads could be captured by a local of the same name.
    fn_depth: usize,
}

fn metrics_add(acc: &mut (usize, usize), m: (usize, usize)) {
    acc.0 = acc.0.saturating_add(m.0);
    acc.1 = acc.1.max(m.1);
}

fn metrics_node(children: (usize, usize)) -> (usize, usize) {
    (children.0.saturating_add(1), children.1.saturating_add(1))
}

/// (node count, tree depth) of an expression. Recursion depth is bounded by
/// the tree depth, which the parser and the inliner both cap.
fn expr_metrics(expr: &HlsExpr) -> (usize, usize) {
    let mut acc = (0usize, 0usize);
    match expr {
        HlsExpr::StringLit(_) | HlsExpr::NumberLit(_) | HlsExpr::BoolLit(_) | HlsExpr::Var(_) => {}
        HlsExpr::BinOp { left, right, .. } => {
            metrics_add(&mut acc, expr_metrics(left));
            metrics_add(&mut acc, expr_metrics(right));
        }
        HlsExpr::UnaryOp { expr, .. } | HlsExpr::Reason(expr) => {
            metrics_add(&mut acc, expr_metrics(expr));
        }
        HlsExpr::Property { object, .. } => metrics_add(&mut acc, expr_metrics(object)),
        HlsExpr::Index { object, index } => {
            metrics_add(&mut acc, expr_metrics(object));
            metrics_add(&mut acc, expr_metrics(index));
        }
        HlsExpr::Call { args, .. } | HlsExpr::List(args) => {
            for a in args {
                metrics_add(&mut acc, expr_metrics(a));
            }
        }
        HlsExpr::Object(pairs) => {
            for (_, v) in pairs {
                metrics_add(&mut acc, expr_metrics(v));
            }
        }
        HlsExpr::Ternary {
            condition,
            then_expr,
            else_expr,
        } => {
            metrics_add(&mut acc, expr_metrics(condition));
            metrics_add(&mut acc, expr_metrics(then_expr));
            metrics_add(&mut acc, expr_metrics(else_expr));
        }
    }
    metrics_node(acc)
}

fn block_metrics(stmts: &[HlsStatement]) -> (usize, usize) {
    let mut acc = (0usize, 0usize);
    for s in stmts {
        metrics_add(&mut acc, stmt_metrics(s));
    }
    acc
}

/// (node count, tree depth) of a statement, including nested expressions.
fn stmt_metrics(stmt: &HlsStatement) -> (usize, usize) {
    let mut acc = (0usize, 0usize);
    match stmt {
        HlsStatement::Let { value, .. } => metrics_add(&mut acc, expr_metrics(value)),
        HlsStatement::State { initial, .. } => metrics_add(&mut acc, expr_metrics(initial)),
        HlsStatement::Assign { value, .. } => metrics_add(&mut acc, expr_metrics(value)),
        HlsStatement::Text(e) | HlsStatement::Navigate(e) | HlsStatement::Search(e) => {
            metrics_add(&mut acc, expr_metrics(e));
        }
        HlsStatement::Emit { payload, .. } => metrics_add(&mut acc, expr_metrics(payload)),
        HlsStatement::Return(e) => {
            if let Some(e) = e {
                metrics_add(&mut acc, expr_metrics(e));
            }
        }
        HlsStatement::Remember { key, value, .. } => {
            metrics_add(&mut acc, expr_metrics(key));
            metrics_add(&mut acc, expr_metrics(value));
        }
        HlsStatement::QueryMemory { query, .. } => metrics_add(&mut acc, expr_metrics(query)),
        HlsStatement::Call { args, .. } => {
            for a in args {
                metrics_add(&mut acc, expr_metrics(a));
            }
        }
        HlsStatement::FnDef { body, .. } => metrics_add(&mut acc, block_metrics(body)),
        HlsStatement::Element {
            attributes,
            children,
            ..
        } => {
            for (_, v) in attributes {
                metrics_add(&mut acc, expr_metrics(v));
            }
            metrics_add(&mut acc, block_metrics(children));
        }
        HlsStatement::If {
            condition,
            then_branch,
            else_branch,
        } => {
            metrics_add(&mut acc, expr_metrics(condition));
            metrics_add(&mut acc, block_metrics(then_branch));
            if let Some(eb) = else_branch {
                metrics_add(&mut acc, block_metrics(eb));
            }
        }
        HlsStatement::For { list, body, .. } => {
            metrics_add(&mut acc, expr_metrics(list));
            metrics_add(&mut acc, block_metrics(body));
        }
        HlsStatement::While { condition, body } => {
            metrics_add(&mut acc, expr_metrics(condition));
            metrics_add(&mut acc, block_metrics(body));
        }
        HlsStatement::Comment(_) | HlsStatement::Capability(_) => {}
    }
    metrics_node(acc)
}

// =============================================================================
// PARSER
// =============================================================================

thread_local! {
    /// Current parser nesting depth for this thread. See [`MAX_PARSE_NESTING`].
    static PARSE_DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// RAII guard for one level of parser nesting. The counter is decremented in
/// `Drop`, so every exit path (success, `Error`, `Failure`, `?`, unwinding)
/// gives the level back.
struct DepthGuard;

impl DepthGuard {
    /// Take one level, or fail the parse with `ErrorKind::TooLarge` if the
    /// nesting limit is already reached.
    fn enter(input: &str) -> Result<DepthGuard, nom::Err<nom::error::Error<&str>>> {
        PARSE_DEPTH.with(|d| {
            let n = d.get();
            if n >= MAX_PARSE_NESTING {
                Err(nom::Err::Failure(nom::error::Error::new(
                    input,
                    nom::error::ErrorKind::TooLarge,
                )))
            } else {
                d.set(n + 1);
                Ok(DepthGuard)
            }
        })
    }
}

impl Drop for DepthGuard {
    fn drop(&mut self) {
        PARSE_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// Reset the nesting counter, in case an earlier panic left it non-zero.
fn reset_parse_depth() {
    PARSE_DEPTH.with(|d| d.set(0));
}

/// Parse a whole program.
///
/// The whole input must parse: anything but whitespace after the last
/// statement that parses is an error naming the byte where parsing stopped.
/// It used to be dropped, so a program with one statement the grammar does
/// not have compiled to its prefix and reported success.
/// Errors are short messages that do not echo the (possibly huge) source.
fn parse_source(source: &str) -> Result<Vec<HlsStatement>, String> {
    reset_parse_depth();
    let result = parse_program(source);
    reset_parse_depth();
    match result {
        Ok((rest, statements)) => {
            if rest.trim().is_empty() {
                Ok(statements)
            } else {
                Err(format!(
                    "Parse error at byte {}: not a statement",
                    source.len() - rest.len()
                ))
            }
        }
        Err(nom::Err::Error(e)) | Err(nom::Err::Failure(e)) => {
            let offset = source.len() - e.input.len();
            if e.code == nom::error::ErrorKind::TooLarge {
                Err(format!(
                    "Parse error at byte {}: nesting, operator chain, else-if chain, access chain or object literal exceeds limit",
                    offset
                ))
            } else {
                Err(format!("Parse error at byte {}: {:?}", offset, e.code))
            }
        }
        Err(nom::Err::Incomplete(_)) => Err("Parse error: incomplete input".to_string()),
    }
}

fn parse_program(input: &str) -> IResult<&str, Vec<HlsStatement>> {
    many0(preceded(multispace0, parse_statement)).parse(input)
}

fn parse_statement(input: &str) -> IResult<&str, HlsStatement> {
    alt((
        parse_element_stmt,
        parse_fn_def_stmt,
        parse_let_stmt,
        parse_state_stmt,
        parse_if_stmt,
        parse_for_stmt,
        parse_while_stmt,
        parse_assign_stmt,
        parse_call_stmt,
        parse_text_stmt,
        parse_navigate_stmt,
        parse_search_stmt,
        parse_return_stmt,
        parse_comment,
        parse_capability_stmt,
    ))
    .parse(input)
}

fn parse_capability_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("capability").parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, name) = take_while1(|c: char| c.is_alphanumeric() || c == '_').parse(input)?;
    Ok((input, HlsStatement::Capability(name.to_string())))
}

/// What separates a statement keyword from its operand: whitespace, or
/// nothing when the operand opens with a parenthesis (`return(x)`,
/// `navigate("u")`).
fn keyword_gap(input: &str) -> IResult<&str, &str> {
    alt((multispace1, peek(tag("(")))).parse(input)
}

fn parse_navigate_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("navigate").parse(input)?;
    let (input, _) = keyword_gap(input)?;
    let (input, url) = parse_expr(input)?;
    Ok((input, HlsStatement::Navigate(url)))
}

fn parse_search_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("search").parse(input)?;
    let (input, _) = keyword_gap(input)?;
    let (input, query) = parse_expr(input)?;
    Ok((input, HlsStatement::Search(query)))
}

fn parse_return_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("return").parse(input)?;
    // `return` as a whole word: `returned` is not `return` and a leftover `ed`.
    let (input, _) = word_boundary(input)?;
    let (input, expr) = opt(preceded(keyword_gap, parse_expr)).parse(input)?;
    Ok((input, HlsStatement::Return(expr)))
}

fn parse_fn_def_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("fn").parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, name) = parse_identifier(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('(').parse(input)?;
    let (input, params) =
        separated_list0((multispace0, nom_char(','), multispace0), parse_param).parse(input)?;
    let (input, _) = nom_char(')').parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, return_type) = opt(preceded((tag("->"), multispace0), parse_type)).parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('{').parse(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, body) = many0(preceded(multispace0, parse_statement)).parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('}').parse(input)?;

    Ok((
        input,
        HlsStatement::FnDef {
            name: name.to_string(),
            params,
            body,
            return_type,
        },
    ))
}

fn parse_param(input: &str) -> IResult<&str, (String, HlsType)> {
    let (input, name) = parse_identifier(input)?;
    let (input, _) = multispace0(input)?;
    let (input, typ) = opt(preceded((nom_char(':'), multispace0), parse_type)).parse(input)?;
    Ok((input, (name.to_string(), typ.unwrap_or(HlsType::Any))))
}

fn parse_type(input: &str) -> IResult<&str, HlsType> {
    alt((
        value(HlsType::String, tag("string")),
        value(HlsType::Number, tag("number")),
        value(HlsType::Boolean, tag("boolean")),
        value(HlsType::Element, tag("element")),
        parse_list_type,
        value(HlsType::Any, tag("any")),
    ))
    .parse(input)
}

/// `list<T>`. Takes a nesting level once `list<` has matched, so a failure
/// inside `T` is not retried by another alternative.
fn parse_list_type(input: &str) -> IResult<&str, HlsType> {
    let (input, _) = tag("list<").parse(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, inner) = parse_type(input)?;
    let (input, _) = tag(">").parse(input)?;
    Ok((input, HlsType::List(Box::new(inner))))
}

fn parse_assign_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, name) = parse_identifier(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('=').parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, value) = parse_expr(input)?;
    Ok((
        input,
        HlsStatement::Assign {
            name: name.to_string(),
            value,
        },
    ))
}

/// Statement keywords whose operand may begin with `(`. They are tried after
/// the call statement, so without this `return (a + b) * 2` was read as a call
/// to a function named `return` followed by input that is not a statement, and
/// `navigate("u")` as a call to an unknown host function that did nothing.
const STATEMENT_KEYWORDS: [&str; 4] = ["return", "text", "navigate", "search"];

fn parse_call_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let start = input;
    let (input, name) = parse_identifier(input)?;
    if STATEMENT_KEYWORDS.contains(&name) {
        return Err(nom::Err::Error(nom::error::Error::new(
            start,
            nom::error::ErrorKind::Tag,
        )));
    }
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('(').parse(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, _) = multispace0(input)?;
    let (input, args) =
        separated_list0((multispace0, nom_char(','), multispace0), parse_expr).parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char(')').parse(input)?;
    Ok((
        input,
        HlsStatement::Call {
            name: name.to_string(),
            args,
        },
    ))
}

fn parse_element_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("element").parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, tag_name) = parse_identifier(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('{').parse(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, _) = multispace0(input)?;

    // Parse attributes and children inside the element, in any order.
    let (input, items) = many0(preceded(multispace0, parse_element_item)).parse(input)?;

    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('}').parse(input)?;

    // Each list keeps source order; the two lists are independent.
    let mut attributes = Vec::new();
    let mut children = Vec::new();
    let mut events: Vec<HlsEvent> = Vec::new();
    for item in items {
        match item {
            ElementItem::Attribute(key, value) => attributes.push((key, value)),
            ElementItem::Child(stmt) => children.push(stmt),
            // Two lines for one event: the later wins.
            ElementItem::Event(event) => {
                events.retain(|e| e.event_type != event.event_type);
                events.push(event);
            }
        }
    }

    Ok((
        input,
        HlsStatement::Element {
            tag: tag_name.to_string(),
            attributes,
            children,
            events,
        },
    ))
}

/// One line of an element body.
enum ElementItem {
    Attribute(String, HlsExpr),
    Event(HlsEvent),
    Child(HlsStatement),
}

fn parse_element_item(input: &str) -> IResult<&str, ElementItem> {
    alt((
        map(parse_attribute_line, |(key, value)| {
            ElementItem::Attribute(key, value)
        }),
        map(parse_event_line, ElementItem::Event),
        map(parse_element_child, ElementItem::Child),
    ))
    .parse(input)
}

/// `on EVENT HANDLER`, the three words on one line. Only reachable from an
/// element body, so a variable or function called `on` (or `once`, `online`:
/// the keyword is a whole word followed by blanks) elsewhere is untouched.
fn parse_event_line(input: &str) -> IResult<&str, HlsEvent> {
    fn blanks(input: &str) -> IResult<&str, &str> {
        take_while1(|c: char| c == ' ' || c == '\t').parse(input)
    }
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("on").parse(input)?;
    let (input, _) = blanks(input)?;
    let (input, event_type) = parse_identifier(input)?;
    let (input, _) = blanks(input)?;
    let (input, handler) = parse_identifier(input)?;
    Ok((
        input,
        HlsEvent {
            event_type: event_type.to_string(),
            handler: handler.to_string(),
        },
    ))
}

/// `attribute NAME EXPR`. Only reachable from an element body, so a top-level
/// or function-body `attribute ...` is not a statement.
fn parse_attribute_line(input: &str) -> IResult<&str, (String, HlsExpr)> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("attribute").parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, name) = parse_identifier(input)?;
    let (input, _) = multispace1(input)?;
    let (input, value) = parse_expr(input)?;
    Ok((input, (name.to_string(), value)))
}

fn parse_element_child(input: &str) -> IResult<&str, HlsStatement> {
    alt((
        parse_element_stmt,
        parse_text_stmt,
        parse_if_stmt,
        parse_for_stmt,
    ))
    .parse(input)
}

fn parse_let_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("let").parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, name) = parse_identifier(input)?;
    let (input, _) = multispace0(input)?;
    let (input, type_annotation) =
        opt(preceded((nom_char(':'), multispace0), parse_type)).parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('=').parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, value) = parse_expr(input)?;

    Ok((
        input,
        HlsStatement::Let {
            name: name.to_string(),
            value,
            type_annotation,
        },
    ))
}

fn parse_state_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("state").parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, name) = parse_identifier(input)?;
    let (input, _) = multispace0(input)?;
    let (input, type_annotation) =
        opt(preceded((nom_char(':'), multispace0), parse_type)).parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('=').parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, initial) = parse_expr(input)?;

    Ok((
        input,
        HlsStatement::State {
            name: name.to_string(),
            initial,
            type_annotation,
        },
    ))
}

/// `{ statements }`. Takes one nesting level while the statements are parsed;
/// the level is given back at the closing brace.
fn parse_block(input: &str) -> IResult<&str, Vec<HlsStatement>> {
    let (input, _) = nom_char('{').parse(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, body) = many0(preceded(multispace0, parse_statement)).parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('}').parse(input)?;
    Ok((input, body))
}

/// `if COND { .. }` followed by any number of `else if COND { .. }` and an
/// optional `else { .. }`:
///
/// ```text
/// if_stmt = "if" cond block { "else" "if" cond block } [ "else" block ]
/// ```
///
/// `else if C { B } rest` is sugar for `else { if C { B } rest }`: the tree
/// is the nested one, built from the end of the chain, so the AST and the
/// code are exactly those of the hand-nested form. The chain is read in a
/// loop, not by recursion, and each block takes a nesting level only while it
/// is parsed, so a chain does not use up [`MAX_PARSE_NESTING`] per link; it is
/// bounded by [`MAX_ELSE_IF_LINKS`] instead. An `else` that is not followed by
/// a block or an `else if` is left alone, as it was before `else if`.
fn parse_if_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("if").parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, condition) = parse_expr(input)?;
    let (input, _) = multispace0(input)?;
    let (mut input, then_branch) = parse_block(input)?;

    let mut links: Vec<(HlsExpr, Vec<HlsStatement>)> = Vec::new();
    let mut final_else: Option<Vec<HlsStatement>> = None;
    loop {
        let keyword: IResult<&str, &str> = preceded(multispace0, tag("else")).parse(input);
        let after_else = match keyword {
            Ok((rest, _)) => rest,
            Err(nom::Err::Error(_)) => break,
            Err(e) => return Err(e),
        };
        match parse_else_if_link(after_else) {
            Ok((rest, link)) => {
                if links.len() >= MAX_ELSE_IF_LINKS {
                    return Err(nom::Err::Failure(nom::error::Error::new(
                        after_else,
                        nom::error::ErrorKind::TooLarge,
                    )));
                }
                links.push(link);
                input = rest;
                continue;
            }
            Err(nom::Err::Error(_)) => {}
            Err(e) => return Err(e),
        }
        let plain: IResult<&str, Vec<HlsStatement>> =
            preceded(multispace0, parse_block).parse(after_else);
        match plain {
            Ok((rest, block)) => {
                final_else = Some(block);
                input = rest;
            }
            Err(nom::Err::Error(_)) => {}
            Err(e) => return Err(e),
        }
        break;
    }

    // Build the nested form from the last link back to the first.
    let mut else_branch = final_else;
    while let Some((cond, body)) = links.pop() {
        else_branch = Some(vec![HlsStatement::If {
            condition: cond,
            then_branch: body,
            else_branch,
        }]);
    }

    Ok((
        input,
        HlsStatement::If {
            condition,
            then_branch,
            else_branch,
        },
    ))
}

/// What follows `else` in `else if COND { .. }`: the condition and the block.
fn parse_else_if_link(input: &str) -> IResult<&str, (HlsExpr, Vec<HlsStatement>)> {
    let (input, _) = multispace1(input)?;
    let (input, _) = tag("if").parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, condition) = parse_expr(input)?;
    let (input, _) = multispace0(input)?;
    let (input, body) = parse_block(input)?;
    Ok((input, (condition, body)))
}

fn parse_for_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("for").parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, item) = parse_identifier(input)?;
    let (input, _) = multispace1(input)?;
    let (input, _) = tag("in").parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, list) = parse_expr(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('{').parse(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, body) = many0(preceded(multispace0, parse_statement)).parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('}').parse(input)?;

    Ok((
        input,
        HlsStatement::For {
            item: item.to_string(),
            list,
            body,
        },
    ))
}

fn parse_while_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("while").parse(input)?;
    let (input, _) = multispace1(input)?;
    let (input, condition) = parse_expr(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('{').parse(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, body) = many0(preceded(multispace0, parse_statement)).parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('}').parse(input)?;

    Ok((input, HlsStatement::While { condition, body }))
}

fn parse_text_stmt(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("text").parse(input)?;
    let (input, _) = keyword_gap(input)?;
    let (input, expr) = parse_expr(input)?;

    Ok((input, HlsStatement::Text(expr)))
}

fn parse_comment(input: &str) -> IResult<&str, HlsStatement> {
    let (input, _) = multispace0(input)?;
    let (input, _) = tag("//").parse(input)?;
    let (input, comment) = take_while(|c| c != '\n').parse(input)?;

    Ok((input, HlsStatement::Comment(comment.to_string())))
}

// Expression parser

/// An expression: the conditional `COND ? A : B` at the lowest precedence, or
/// the `||` level below it.
///
/// ```text
/// expr = or_expr [ "?" expr ":" expr ]
/// ```
///
/// It is right-associative (`a ? b : c ? d : e` is `a ? b : (c ? d : e)`) and
/// both branches are whole expressions, so a ternary may be the middle of
/// another. Whitespace and newlines are allowed around `?` and `:`; no
/// statement starts with either, so nothing after a complete expression is
/// taken for them by mistake. The `:` of an object literal pair
/// (`{a: c ? 1 : 2}`) follows the key before the value is parsed, so the two
/// never meet. A ternary takes one nesting level while its branches are
/// parsed, so a chain of them is bounded by [`MAX_PARSE_NESTING`].
fn parse_expr(input: &str) -> IResult<&str, HlsExpr> {
    let (input, condition) = parse_or_expr(input)?;
    let (after_space, _) = multispace0(input)?;
    let Some(rest) = after_space.strip_prefix('?') else {
        return Ok((input, condition));
    };
    let _guard = DepthGuard::enter(rest)?;
    let (rest, _) = multispace0(rest)?;
    let (rest, then_expr) = parse_expr(rest)?;
    let (rest, _) = multispace0(rest)?;
    let (rest, _) = nom_char(':').parse(rest)?;
    let (rest, _) = multispace0(rest)?;
    let (rest, else_expr) = parse_expr(rest)?;
    Ok((
        rest,
        HlsExpr::Ternary {
            condition: Box::new(condition),
            then_expr: Box::new(then_expr),
            else_expr: Box::new(else_expr),
        },
    ))
}

/// Parse a left-associative chain `operand (op operand)*` iteratively. At
/// most [`MAX_CHAIN_OPERANDS`] operands are accepted; a longer chain is a hard
/// `Failure`, never silently truncated, so the left-deep tree it builds stays
/// shallow.
fn parse_chain<'a>(
    input: &'a str,
    operand: fn(&'a str) -> IResult<&'a str, HlsExpr>,
    operator: fn(&'a str) -> IResult<&'a str, ProtocolBinOp>,
) -> IResult<&'a str, HlsExpr> {
    let (mut input, mut acc) = operand(input)?;
    let mut count = 1usize;
    loop {
        match (multispace0, operator, multispace0, operand).parse(input) {
            Ok((rest, (_, op, _, right))) => {
                count += 1;
                if count > MAX_CHAIN_OPERANDS {
                    return Err(nom::Err::Failure(nom::error::Error::new(
                        input,
                        nom::error::ErrorKind::TooLarge,
                    )));
                }
                acc = HlsExpr::BinOp {
                    left: Box::new(acc),
                    op,
                    right: Box::new(right),
                };
                input = rest;
            }
            Err(nom::Err::Error(_)) => return Ok((input, acc)),
            Err(e) => return Err(e),
        }
    }
}

fn or_op(input: &str) -> IResult<&str, ProtocolBinOp> {
    value(ProtocolBinOp::Or, tag("||")).parse(input)
}

fn and_op(input: &str) -> IResult<&str, ProtocolBinOp> {
    value(ProtocolBinOp::And, tag("&&")).parse(input)
}

fn additive_op(input: &str) -> IResult<&str, ProtocolBinOp> {
    // `++` is tried before `+`, or `a ++ b` would parse as `a + (+b)` and
    // fail (there is no unary plus). Same precedence and associativity as `+`.
    alt((
        value(ProtocolBinOp::Concat, tag("++")),
        value(ProtocolBinOp::Add, tag("+")),
        value(ProtocolBinOp::Sub, tag("-")),
    ))
    .parse(input)
}

fn multiplicative_op(input: &str) -> IResult<&str, ProtocolBinOp> {
    alt((
        value(ProtocolBinOp::Mul, tag("*")),
        value(ProtocolBinOp::Div, tag("/")),
        value(ProtocolBinOp::Mod, tag("%")),
    ))
    .parse(input)
}

fn parse_or_expr(input: &str) -> IResult<&str, HlsExpr> {
    parse_chain(input, parse_and_expr, or_op)
}

fn parse_and_expr(input: &str) -> IResult<&str, HlsExpr> {
    parse_chain(input, parse_comparison_expr, and_op)
}

fn parse_additive_expr(input: &str) -> IResult<&str, HlsExpr> {
    parse_chain(input, parse_multiplicative_expr, additive_op)
}

fn parse_multiplicative_expr(input: &str) -> IResult<&str, HlsExpr> {
    parse_chain(input, parse_unary_expr, multiplicative_op)
}

/// Prefix `!` / `-`. Each prefix takes one nesting level once matched.
fn parse_unary_expr(input: &str) -> IResult<&str, HlsExpr> {
    alt((parse_not_expr, parse_neg_expr, parse_primary_expr)).parse(input)
}

fn parse_not_expr(input: &str) -> IResult<&str, HlsExpr> {
    let (input, _) = tag("!").parse(input)?;
    let (input, _) = multispace0(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, e) = parse_unary_expr(input)?;
    Ok((
        input,
        HlsExpr::UnaryOp {
            op: ProtocolUnaryOp::Not,
            expr: Box::new(e),
        },
    ))
}

fn parse_neg_expr(input: &str) -> IResult<&str, HlsExpr> {
    let (input, _) = tag("-").parse(input)?;
    let (input, _) = multispace0(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, e) = parse_unary_expr(input)?;
    Ok((
        input,
        HlsExpr::UnaryOp {
            op: ProtocolUnaryOp::Neg,
            expr: Box::new(e),
        },
    ))
}

/// One link after a primary: `.name` or `[index]`.
enum PostfixLink {
    Property(String),
    Index(HlsExpr),
}

/// A primary expression and the property / index accesses on it:
/// `a.b[0].c`, `f(x).y`, `{a: 1}.a`, `[1, 2][0]`, `"abc"[1]`.
///
/// A link must follow what it applies to with nothing between: a `.` or `[`
/// after whitespace or a newline is not a link, so `x` newline `[1]` is not
/// joined and `1.5` stays a number (the number parser takes the `.5`). The
/// links are parsed in a loop and build a left-deep tree; at most
/// [`MAX_POSTFIX_LINKS`] are accepted, a longer chain being a hard `Failure`.
/// Assignment to an access (`a.b = 1`) is not part of the grammar.
fn parse_primary_expr(input: &str) -> IResult<&str, HlsExpr> {
    let (mut input, mut acc) = parse_atom_expr(input)?;
    let mut links = 0usize;
    loop {
        match alt((parse_property_link, parse_index_link)).parse(input) {
            Ok((rest, link)) => {
                links += 1;
                if links > MAX_POSTFIX_LINKS {
                    return Err(nom::Err::Failure(nom::error::Error::new(
                        input,
                        nom::error::ErrorKind::TooLarge,
                    )));
                }
                acc = match link {
                    PostfixLink::Property(property) => HlsExpr::Property {
                        object: Box::new(acc),
                        property,
                    },
                    PostfixLink::Index(index) => HlsExpr::Index {
                        object: Box::new(acc),
                        index: Box::new(index),
                    },
                };
                input = rest;
            }
            Err(nom::Err::Error(_)) => return Ok((input, acc)),
            Err(e) => return Err(e),
        }
    }
}

/// `.name`: the name starts with a letter or `_`, so `x.5` is not a link.
fn parse_property_link(input: &str) -> IResult<&str, PostfixLink> {
    let (input, _) = nom_char('.').parse(input)?;
    match input.chars().next() {
        Some(c) if c.is_alphabetic() || c == '_' => {}
        _ => {
            return Err(nom::Err::Error(nom::error::Error::new(
                input,
                nom::error::ErrorKind::Alpha,
            )))
        }
    }
    let (input, name) = parse_identifier(input)?;
    Ok((input, PostfixLink::Property(name.to_string())))
}

/// `[index]`. Takes a nesting level once `[` has matched.
fn parse_index_link(input: &str) -> IResult<&str, PostfixLink> {
    let (input, _) = nom_char('[').parse(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, _) = multispace0(input)?;
    let (input, index) = parse_expr(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char(']').parse(input)?;
    Ok((input, PostfixLink::Index(index)))
}

/// The alternatives start with distinct tokens (`"`, digit, `[`, `{`,
/// identifier, `(`), so none of them re-parses another's input. `reason(...)`
/// is handled inside [`parse_var_or_call_expr`] so its argument is parsed
/// exactly once.
///
/// `{` starts an object literal only here, at the start of a primary. A block
/// (`if c { .. }`, `while c { .. }`, `for x in l { .. }`, `fn f() { .. }`,
/// `element e { .. }`) never starts where a primary does: it follows a
/// complete expression (or a name or parameter list), and an expression ends
/// before a `{` because no operator, call suffix or postfix link starts with
/// one. So `if x { .. }` leaves the `{` to the block parser, and a statement
/// cannot begin with `{`.
fn parse_atom_expr(input: &str) -> IResult<&str, HlsExpr> {
    alt((
        parse_string_expr,
        parse_number_expr,
        parse_bool_expr,
        parse_list_expr,
        parse_object_expr,
        parse_var_or_call_expr,
        parse_paren_expr,
    ))
    .parse(input)
}

/// `{ key: EXPR, "other key": EXPR }`: keys are identifiers or string
/// literals, a trailing comma is allowed, `{}` is the empty object, and
/// whitespace (newlines too) is allowed anywhere between tokens. At most
/// [`MAX_OBJECT_PAIRS`] pairs.
fn parse_object_expr(input: &str) -> IResult<&str, HlsExpr> {
    let (input, _) = nom_char('{').parse(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (mut rest, _) = multispace0(input)?;
    let mut pairs: Vec<(String, HlsExpr)> = Vec::new();
    loop {
        if let Some(after) = rest.strip_prefix('}') {
            return Ok((after, HlsExpr::Object(pairs)));
        }
        if pairs.len() >= MAX_OBJECT_PAIRS {
            return Err(nom::Err::Failure(nom::error::Error::new(
                rest,
                nom::error::ErrorKind::TooLarge,
            )));
        }
        let (r, key) = alt((parse_string_lit, parse_identifier)).parse(rest)?;
        let (r, _) = multispace0(r)?;
        let (r, _) = nom_char(':').parse(r)?;
        let (r, _) = multispace0(r)?;
        let (r, value) = parse_expr(r)?;
        pairs.push((key.to_string(), value));
        let (r, _) = multispace0(r)?;
        match r.strip_prefix(',') {
            Some(after) => {
                let (after, _) = multispace0(after)?;
                rest = after;
            }
            None => {
                let (r, _) = nom_char('}').parse(r)?;
                return Ok((r, HlsExpr::Object(pairs)));
            }
        }
    }
}

fn parse_list_expr(input: &str) -> IResult<&str, HlsExpr> {
    let (input, _) = nom_char('[').parse(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, _) = multispace0(input)?;
    let (input, items) =
        separated_list0((multispace0, nom_char(','), multispace0), parse_expr).parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char(']').parse(input)?;

    Ok((input, HlsExpr::List(items)))
}

/// Optional call suffix `( args )`. Takes a nesting level once `(` has matched.
fn parse_call_suffix(input: &str) -> IResult<&str, Vec<HlsExpr>> {
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char('(').parse(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, _) = multispace0(input)?;
    let (input, args) =
        separated_list0((multispace0, nom_char(','), multispace0), parse_expr).parse(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char(')').parse(input)?;
    Ok((input, args))
}

fn parse_var_or_call_expr(input: &str) -> IResult<&str, HlsExpr> {
    let (input, name) = parse_identifier(input)?;
    let (input, call) = opt(parse_call_suffix).parse(input)?;

    Ok((
        input,
        match call {
            Some(mut args) => {
                // `reason(query)` with exactly one argument is the reason
                // expression; any other arity stays an ordinary call.
                if name == "reason" && args.len() == 1 {
                    match args.pop() {
                        Some(query) => HlsExpr::Reason(Box::new(query)),
                        None => HlsExpr::Var(name.to_string()),
                    }
                } else {
                    HlsExpr::Call {
                        name: name.to_string(),
                        args,
                    }
                }
            }
            None => HlsExpr::Var(name.to_string()),
        },
    ))
}

fn parse_paren_expr(input: &str) -> IResult<&str, HlsExpr> {
    let (input, _) = nom_char('(').parse(input)?;
    let _guard = DepthGuard::enter(input)?;
    let (input, _) = multispace0(input)?;
    let (input, expr) = parse_expr(input)?;
    let (input, _) = multispace0(input)?;
    let (input, _) = nom_char(')').parse(input)?;
    Ok((input, expr))
}

fn parse_comparison_expr(input: &str) -> IResult<&str, HlsExpr> {
    let (input, left) = parse_additive_expr(input)?;
    let (input, op_right) = opt((
        multispace0,
        alt((
            value(ProtocolBinOp::Eq, tag("==")),
            value(ProtocolBinOp::Ne, tag("!=")),
            value(ProtocolBinOp::Le, tag("<=")),
            value(ProtocolBinOp::Ge, tag(">=")),
            value(ProtocolBinOp::Lt, tag("<")),
            value(ProtocolBinOp::Gt, tag(">")),
        )),
        multispace0,
        parse_additive_expr,
    ))
    .parse(input)?;

    Ok((
        input,
        match op_right {
            Some((_, op, _, right)) => HlsExpr::BinOp {
                left: Box::new(left),
                op,
                right: Box::new(right),
            },
            None => left,
        },
    ))
}

fn parse_string_expr(input: &str) -> IResult<&str, HlsExpr> {
    let (input, s) = parse_string_lit(input)?;
    Ok((input, HlsExpr::StringLit(s.to_string())))
}

fn parse_string_lit(input: &str) -> IResult<&str, &str> {
    let (input, _) = nom_char('"').parse(input)?;
    let (input, content) = take_while(|c| c != '"').parse(input)?;
    let (input, _) = nom_char('"').parse(input)?;
    Ok((input, content))
}

fn parse_number_expr(input: &str) -> IResult<&str, HlsExpr> {
    let (input, num_str) =
        recognize((opt(nom_char('-')), digit1, opt((nom_char('.'), digit1)))).parse(input)?;

    let num: f64 = num_str.parse().unwrap_or(0.0);
    Ok((input, HlsExpr::NumberLit(num)))
}

/// Whether `c` can be part of an identifier (see [`parse_identifier`]).
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Succeeds, consuming nothing, when the next character is not part of an
/// identifier: the end of a keyword, as opposed to the start of a longer name
/// (`true` against `trueish`).
fn word_boundary(input: &str) -> IResult<&str, ()> {
    match input.chars().next() {
        Some(c) if is_word_char(c) => Err(nom::Err::Error(nom::error::Error::new(
            input,
            nom::error::ErrorKind::Tag,
        ))),
        _ => Ok((input, ())),
    }
}

/// `true` or `false` as a whole word: `trueish` and `false_count` are
/// identifiers, not a boolean followed by leftover text.
fn parse_bool_expr(input: &str) -> IResult<&str, HlsExpr> {
    terminated(
        alt((
            value(HlsExpr::BoolLit(true), tag("true")),
            value(HlsExpr::BoolLit(false), tag("false")),
        )),
        word_boundary,
    )
    .parse(input)
}

fn parse_identifier(input: &str) -> IResult<&str, &str> {
    take_while1(|c: char| c.is_alphanumeric() || c == '_').parse(input)
}

// =============================================================================
// TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compile_simple_element() {
        let source = r#"element div {}"#;
        let binary = Compiler::compile(source).unwrap();

        assert!(!binary.instructions.is_empty());
        assert!(matches!(
            &binary.instructions[0],
            Instruction::DefineElement { tag, .. } if tag == "div"
        ));
    }

    #[test]
    fn test_compile_nested_elements() {
        let source = r#"
            element container {
                element child {}
            }
        "#;
        let binary = Compiler::compile(source).unwrap();

        // Should have: DefineElement(container), DefineElement(child), AddChild
        assert!(binary.instructions.len() >= 3);
    }

    #[test]
    fn test_compile_with_text() {
        let source = r#"
            element div {
                text "Hello World"
            }
        "#;
        let binary = Compiler::compile(source).unwrap();

        // Inside an element the text is a child element of its own, with an id
        // the compiler knows, attached to the element around it.
        assert_eq!(
            binary.instructions,
            vec![
                def(1, "div"),
                push_str("text"),
                Instruction::DefineElementFromStack { id: 2 },
                push_str("Hello World"),
                set_attr(2, "content"),
                Instruction::AddChild {
                    parent_id: 1,
                    child_id: 2
                },
            ]
        );
    }

    #[test]
    fn test_top_level_text_has_no_parent() {
        let binary = Compiler::compile(r#"text "free""#).unwrap();
        assert_eq!(
            binary.instructions,
            vec![push_str("free"), Instruction::DefineTextFromStack]
        );
    }

    #[test]
    fn test_text_in_a_nested_element_is_attached_to_the_innermost() {
        let binary =
            Compiler::compile("element a {\n element b {\n text \"x\"\n }\n text \"y\"\n}")
                .unwrap();
        let attached: Vec<(u32, u32)> = binary
            .instructions
            .iter()
            .filter_map(|i| match i {
                Instruction::AddChild {
                    parent_id,
                    child_id,
                } => Some((*parent_id, *child_id)),
                _ => None,
            })
            .collect();
        // a = 1, b = 2, text x = 3 (in b), text y = 4 (in a).
        assert_eq!(attached, vec![(1, 2), (2, 3), (1, 4)]);
    }

    #[test]
    fn test_a_host_call_statement_is_followed_by_pop() {
        let binary = Compiler::compile("print(\"x\")").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                push_str("x"),
                Instruction::Call {
                    name: "print".to_string(),
                    num_args: 1
                },
                Instruction::Pop,
            ]
        );
        // remember and emit are ordinary host calls: the grammar has no
        // dedicated statement for them.
        let binary = Compiler::compile("remember(\"k\", 1)\nemit(\"e\")").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                push_str("k"),
                Instruction::Push(serde_json::json!(1.0)),
                Instruction::Call {
                    name: "remember".to_string(),
                    num_args: 2
                },
                Instruction::Pop,
                push_str("e"),
                Instruction::Call {
                    name: "emit".to_string(),
                    num_args: 1
                },
                Instruction::Pop,
            ]
        );
    }

    #[test]
    fn test_whitespace_inside_call_parentheses_changes_nothing() {
        let user = "fn f(a, b) {\n  return a\n}\n";
        for (prelude, name) in [(user, "f"), ("", "print")] {
            for form in ["{c}", "let x = {c}"] {
                let compile = |call: &str| {
                    let src = format!("{prelude}{}", form.replace("{c}", call));
                    Compiler::compile(&src)
                        .unwrap_or_else(|e| panic!("{src:?} does not compile: {e}"))
                        .instructions
                };
                let tight = compile(&format!("{name}(1,2)"));
                assert_eq!(tight, compile(&format!("{name}( 1, 2 )")), "{name} {form}");
                assert_eq!(tight, compile(&format!("{name}(1 , 2)")), "{name} {form}");
                assert_eq!(
                    tight,
                    compile(&format!("{name}(\n  1,\n  2\n)")),
                    "{name} {form}"
                );
            }
        }
    }

    #[test]
    fn test_a_call_with_no_arguments_may_hold_whitespace() {
        let tight = Compiler::compile("print()").unwrap().instructions;
        assert_eq!(
            tight,
            vec![
                Instruction::Call {
                    name: "print".to_string(),
                    num_args: 0
                },
                Instruction::Pop,
            ]
        );
        assert_eq!(Compiler::compile("print( )").unwrap().instructions, tight);
        assert_eq!(Compiler::compile("print(\n)").unwrap().instructions, tight);
        let expr = Compiler::compile("let x = len()").unwrap().instructions;
        assert_eq!(
            Compiler::compile("let x = len( )").unwrap().instructions,
            expr
        );
    }

    #[test]
    fn test_emit_with_and_without_spaces_is_the_same_call() {
        let want = vec![
            push_str("x"),
            Instruction::Call {
                name: "emit".to_string(),
                num_args: 1,
            },
            Instruction::Pop,
        ];
        assert_eq!(Compiler::compile("emit(\"x\")").unwrap().instructions, want);
        assert_eq!(
            Compiler::compile("emit( \"x\" )").unwrap().instructions,
            want
        );
    }

    #[test]
    fn test_plus_of_two_unknown_operands_is_unknown() {
        for src in [
            "fn join(a, b) {\n  return a + b\n}\nlet s = join(\"x\", \"y\") + \"z\"",
            "fn f(a, b) {\n  let c = a + b\n  return c + \"x\"\n}\nlet s = f(\"x\", \"y\")",
            "fn f(a, b) {\n  let c = a + b\n  return c + 1\n}\nlet s = f(1, 2)",
            "fn f(a, b) {\n  return -(a + b)\n}\nlet s = f(1, 2)",
        ] {
            Compiler::type_check(src).unwrap_or_else(|e| panic!("{src:?}: {e:?}"));
            Compiler::compile(src).unwrap_or_else(|e| panic!("{src:?}: {e}"));
        }
    }

    #[test]
    fn test_a_parameter_sum_is_still_usable_in_arithmetic() {
        let src = "fn f(a, b) {\n  return (a + b) * 2\n}\nlet n = f(1, 2)";
        Compiler::type_check(src).unwrap();
        Compiler::compile(src).unwrap();
    }

    #[test]
    fn test_a_keyword_before_a_parenthesis_is_not_a_call() {
        let binary = Compiler::compile("return (1 + 2) * 2").unwrap();
        assert_eq!(
            binary.instructions,
            vec![num(6.0), Instruction::Return],
            "return with a parenthesised operand"
        );
        for src in [
            "navigate (\"https://example.org/\")",
            "navigate(\"https://example.org/\")",
        ] {
            let binary = Compiler::compile(src).unwrap();
            assert!(
                binary
                    .instructions
                    .iter()
                    .any(|i| matches!(i, Instruction::NavigateFromStack)),
                "{src}: {:?}",
                binary.instructions
            );
            assert!(
                !binary
                    .instructions
                    .iter()
                    .any(|i| matches!(i, Instruction::Call { .. })),
                "{src}"
            );
        }
    }

    #[test]
    fn test_a_string_plus_a_number_is_still_refused() {
        let err = Compiler::compile("let x = \"a\" + 1").expect_err("string + number");
        assert!(err.to_string().contains("str(x)"), "{err}");
    }

    #[test]
    fn test_a_host_call_expression_keeps_its_result() {
        let binary = Compiler::compile("let n = len(\"ab\")").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                push_str("ab"),
                Instruction::Call {
                    name: "len".to_string(),
                    num_args: 1
                },
                Instruction::Store("n".to_string()),
            ]
        );
    }

    #[test]
    fn test_the_dedicated_statements_leave_nothing_on_the_stack() {
        let binary = Compiler::compile("navigate \"https://example.com\"\nsearch \"q\"").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                push_str("https://example.com"),
                Instruction::NavigateFromStack,
                push_str("q"),
                Instruction::SearchFromStack,
            ]
        );
    }

    #[test]
    fn test_a_zero_divisor_is_not_folded() {
        for op in ["/", "%"] {
            let binary = Compiler::compile(&format!("let x = 1 {op} 0")).unwrap();
            assert_eq!(
                binary.instructions.len(),
                4,
                "{op}: {:?}",
                binary.instructions
            );
            assert!(matches!(binary.instructions[2], Instruction::BinOp(_)));
        }
        let binary = Compiler::compile("let x = 7 % 3").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                Instruction::Push(serde_json::json!(1.0)),
                Instruction::Store("x".to_string())
            ]
        );
    }

    #[test]
    fn test_for_over_a_list_that_is_not_a_literal_is_refused() {
        let err = Compiler::compile("let xs = [1, 2]\nfor x in xs {\n element e {}\n}")
            .expect_err("for over a variable");
        assert!(
            err.to_string().contains("not a literal is not supported"),
            "{err}"
        );
    }

    #[test]
    fn test_a_ternary_built_by_hand_compiles_to_jumps() {
        let lit = |n: f64| Box::new(HlsExpr::NumberLit(n));
        let expr = HlsExpr::Ternary {
            condition: Box::new(HlsExpr::Var("c".to_string())),
            then_expr: lit(1.0),
            else_expr: lit(2.0),
        };
        let mut ctx = CompilerContext::default();
        Compiler::compile_expr(&mut ctx, &expr).expect("compiles");
        assert_eq!(
            ctx.instructions,
            vec![
                Instruction::Load("c".to_string()),
                Instruction::JumpIfNot(4),
                Instruction::Push(serde_json::json!(1.0)),
                Instruction::Jump(5),
                Instruction::Push(serde_json::json!(2.0)),
            ]
        );
    }

    /// The expression of `let v = SRC`.
    fn parse_let_value(src: &str) -> HlsExpr {
        let statements = parse_source(&format!("let v = {src}")).expect("parses");
        match statements.into_iter().next() {
            Some(HlsStatement::Let { value, .. }) => value,
            _ => panic!("not a let statement"),
        }
    }

    #[test]
    fn test_object_literal_parses() {
        assert!(matches!(parse_let_value("{}"), HlsExpr::Object(p) if p.is_empty()));
        assert!(matches!(parse_let_value("{ }"), HlsExpr::Object(p) if p.is_empty()));
        match parse_let_value("{ a: 1, \"b c\": \"x\", }") {
            HlsExpr::Object(p) => {
                assert_eq!(p.len(), 2);
                assert_eq!(p[0].0, "a");
                assert_eq!(p[1].0, "b c");
                assert!(matches!(p[1].1, HlsExpr::StringLit(_)));
            }
            _ => panic!("not an object"),
        }
        // Newlines anywhere between tokens.
        match parse_let_value("{\n  a: 1,\n  b :\n 2\n,\n}") {
            HlsExpr::Object(p) => assert_eq!(p.len(), 2),
            _ => panic!("not an object"),
        }
        // Nested, with lists and calls inside.
        match parse_let_value("{ a: { b: [1, { c: f(2) }] } }") {
            HlsExpr::Object(p) => assert!(matches!(p[0].1, HlsExpr::Object(_))),
            _ => panic!("not an object"),
        }
        // Two pairs with one key are kept in order (the host lets the last
        // one win).
        match parse_let_value("{ k: 1, k: 2 }") {
            HlsExpr::Object(p) => assert_eq!(p.len(), 2),
            _ => panic!("not an object"),
        }
        // Not an object: no colon, no value, a key that is an expression, a
        // missing comma, no close.
        for bad in [
            "{ a }",
            "{ a: }",
            "{ 1 + 1: 2 }",
            "{ a: 1",
            "{ a: 1 b: 2 }",
            "{,}",
        ] {
            assert!(parse_source(&format!("let v = {bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_blocks_after_an_expression_are_not_object_literals() {
        let source = "let x = 1\n\
                      if x == 1 {\n element e {}\n}\n\
                      if x == 1{\n element e {}\n} else {\n element e {}\n}\n\
                      while x < 1 {\n x = 2\n}\n\
                      for i in [1, 2] {\n element e {}\n}\n\
                      fn f() {\n return {}\n}\n\
                      if {a: 1}.a == 1 {\n element e {}\n}";
        let statements = parse_source(source).expect("parses");
        assert_eq!(statements.len(), 7);
        assert!(matches!(statements[1], HlsStatement::If { .. }));
        assert!(matches!(statements[2], HlsStatement::If { .. }));
        assert!(matches!(statements[3], HlsStatement::While { .. }));
        assert!(matches!(statements[4], HlsStatement::For { .. }));
        assert!(matches!(statements[5], HlsStatement::FnDef { .. }));
        assert!(matches!(statements[6], HlsStatement::If { .. }));
    }

    #[test]
    fn test_number_literals_keep_their_fraction() {
        assert!(matches!(parse_let_value("1.5"), HlsExpr::NumberLit(n) if n == 1.5));
        // A fraction is never read as a property.
        assert!(parse_source("let v = a.5").is_err());
    }

    #[test]
    fn test_property_and_index_chains_parse() {
        match parse_let_value("a.b[0].c") {
            HlsExpr::Property { object, property } => {
                assert_eq!(property, "c");
                match *object {
                    HlsExpr::Index { object, index } => {
                        assert!(matches!(*index, HlsExpr::NumberLit(_)));
                        assert!(
                            matches!(*object, HlsExpr::Property { ref property, .. } if property == "b")
                        );
                    }
                    _ => panic!("not an index"),
                }
            }
            _ => panic!("not a property"),
        }
        for ok in [
            "f(x).y",
            "{a: 1}.a",
            "[1, 2][0]",
            "\"abc\"[1]",
            "(a).b",
            "a[ i + 1 ]",
            "a[b[0]]",
            "-a.b",
            "!a.b",
            "a.b + c[1] * 2",
        ] {
            assert!(parse_source(&format!("let v = {ok}")).is_ok(), "{ok}");
        }
    }

    #[test]
    fn test_an_access_must_follow_with_nothing_between() {
        // A `[` or `.` after a newline or a space starts nothing: the
        // leftover is refused, not joined to the line above.
        assert!(parse_source("let a = [1]\n[2]").is_err());
        assert!(parse_source("let a = x\n.b").is_err());
        assert!(parse_source("let a = x [0]").is_err());
        assert!(parse_source("let a = x .b").is_err());
    }

    #[test]
    fn test_assignment_to_an_access_is_refused() {
        assert!(parse_source("let a = {}\na.b = 1").is_err());
        assert!(parse_source("let a = [1]\na[0] = 2").is_err());
    }

    #[test]
    fn test_access_chain_and_object_size_are_bounded() {
        let chain = |n: usize| format!("let v = a{}", ".b".repeat(n));
        assert!(parse_source(&chain(MAX_POSTFIX_LINKS)).is_ok());
        let err = parse_source(&chain(MAX_POSTFIX_LINKS + 1)).expect_err("too long");
        assert!(err.contains("exceeds limit"), "{err}");
        let object = |n: usize| {
            let pairs: Vec<String> = (0..n).map(|i| format!("k{i}: {i}")).collect();
            format!("let v = {{{}}}", pairs.join(", "))
        };
        assert!(parse_source(&object(MAX_OBJECT_PAIRS)).is_ok());
        let err = parse_source(&object(MAX_OBJECT_PAIRS + 1)).expect_err("too many");
        assert!(err.contains("exceeds limit"), "{err}");
    }

    #[test]
    fn test_deep_objects_and_indexes_rejected() {
        let n = 30_000;
        assert_limit_error(&format!("let x = {}1{}", "{a: ".repeat(n), "}".repeat(n)));
        assert_limit_error(&format!("let x = a{}0{}", "[".repeat(n), "]".repeat(n)));
    }

    #[test]
    fn test_object_literal_compiles_to_key_value_pairs_and_an_object_call() {
        let binary = Compiler::compile("let o = {a: 1, \"b c\": \"x\"}").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                Instruction::Push(serde_json::json!("a")),
                Instruction::Push(serde_json::json!(1.0)),
                Instruction::Push(serde_json::json!("b c")),
                Instruction::Push(serde_json::json!("x")),
                Instruction::Call {
                    name: "object".to_string(),
                    num_args: 4
                },
                store("o"),
            ]
        );
        let binary = Compiler::compile("let o = {}").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                Instruction::Call {
                    name: "object".to_string(),
                    num_args: 0
                },
                store("o"),
            ]
        );
    }

    #[test]
    fn test_an_access_chain_compiles_to_get_calls() {
        let get = Instruction::Call {
            name: "get".to_string(),
            num_args: 2,
        };
        let binary = Compiler::compile("let a = 1\nlet v = a.b[0]").unwrap();
        let tail = vec![
            load("a"),
            Instruction::Push(serde_json::json!("b")),
            get.clone(),
            Instruction::Push(serde_json::json!(0.0)),
            get,
            store("v"),
        ];
        assert!(binary.instructions.ends_with(&tail));
    }

    #[test]
    fn test_object_literal_values_see_locals_and_parameters() {
        let source = "fn f(p) {\n  let l = 2\n  return {a: p, b: l}.b\n}\nlet r = f(1)";
        let binary = Compiler::compile(source).unwrap();
        let ins = &binary.instructions;
        assert!(ins.contains(&load_local("p")));
        assert!(ins.contains(&load_local("l")));
        assert!(!ins.contains(&load("p")));
        assert!(!ins.contains(&load("l")));
    }

    #[test]
    fn test_parameters_are_substituted_inside_objects_and_accesses() {
        // `f` is one return statement, so the call is inlined: the argument
        // replaces the parameter in a value and in a list inside the object
        // under an access, and the key `p` is left alone.
        let source = "fn f(p) {\n  return {p: p, q: [p]}.q[0]\n}\nlet r = f(7)";
        let binary = Compiler::compile(source).unwrap();
        let ins = &binary.instructions;
        assert!(ins.contains(&Instruction::Push(serde_json::json!("p"))));
        assert!(ins.contains(&Instruction::Push(serde_json::json!(7.0))));
    }

    #[test]
    fn test_object_and_access_types() {
        assert!(Compiler::compile("let o: any = {a: 1}").is_ok());
        assert!(Compiler::compile("let n: number = {a: 1}.a + 1").is_ok());
        assert!(Compiler::compile("let n = [1, 2][0] + 1").is_ok());
        // Values inside the literal are checked, and so are the parts of an
        // access.
        assert!(Compiler::compile("let o = {a: missing}").is_err());
        assert!(Compiler::compile("let o = {a: 1}\nlet x = o.a[missing]").is_err());
    }

    #[test]
    fn test_compile_conditional() {
        let source = r#"
            if true {
                element visible {}
            } else {
                element hidden {}
            }
        "#;
        let binary = Compiler::compile(source).unwrap();

        // Should only compile the "visible" branch since condition is true
        assert!(binary.instructions.iter().any(|i| matches!(i,
            Instruction::DefineElement { tag, .. } if tag == "visible"
        )));
        assert!(!binary.instructions.iter().any(|i| matches!(i,
            Instruction::DefineElement { tag, .. } if tag == "hidden"
        )));
    }

    #[test]
    fn test_compile_for_loop() {
        let source = r#"
            for item in [1, 2, 3] {
                element item {}
            }
        "#;
        let binary = Compiler::compile(source).unwrap();

        // Should create 3 "item" elements
        let item_count = binary
            .instructions
            .iter()
            .filter(|i| {
                matches!(i,
                    Instruction::DefineElement { tag, .. } if tag == "item"
                )
            })
            .count();
        assert_eq!(item_count, 3);
    }

    #[test]
    fn test_compile_expressions() {
        let source = r#"
            let a = 10
            let b = 20
            let sum = a + b
            if sum > 25 {
                element result {}
            }
        "#;
        let binary = Compiler::compile(source).unwrap();

        // sum = 30, which is > 25, so "result" should be rendered
        assert!(binary.instructions.iter().any(|i| matches!(i,
            Instruction::DefineElement { tag, .. } if tag == "result"
        )));
    }

    #[test]
    fn test_parse_expression_operators() {
        // Test that expressions parse correctly
        let (_, expr) = parse_expr("1 + 2 * 3").unwrap();

        if let HlsExpr::BinOp { op, .. } = expr {
            // Addition should be at top level (lower precedence)
            assert!(matches!(op, ProtocolBinOp::Add));
        } else {
            panic!("Expected binary operation");
        }
    }

    #[test]
    fn test_compile_comment_ignored() {
        let source = r#"
            // This is a comment
            element div {}
        "#;
        let binary = Compiler::compile(source).unwrap();

        // Comment should not affect output
        assert!(!binary.instructions.is_empty());
    }

    #[test]
    fn test_function_inlining() {
        let source = r#"
            fn add(a, b) {
                return a + b
            }
            element div {
                text add(10, 20)
            }
        "#;
        let binary = Compiler::compile(source).unwrap();

        // add(10, 20) should be inlined to 10 + 20 and then folded to 30
        assert!(binary.instructions.iter().any(|i| matches!(i,
            Instruction::Push(val) if val.as_f64() == Some(30.0)
        )));

        // Also check that there's no Call instruction for "add" if it was inlined
        assert!(!binary
            .instructions
            .iter()
            .any(|i| matches!(i, Instruction::Call { .. })));
    }

    #[test]
    fn test_type_error_span_display() {
        let span = Span::new(10, 25);
        assert_eq!(format!("{}", span), "10..25");
    }

    #[test]
    fn test_type_error_line_col() {
        let source = "let x = 1\nlet y = true\nlet z = x + y";
        let span = Span::new(24, 37); // position of "x + y" on line 3
        let (line, _col) = span.line_col(source);
        assert_eq!(line, 3);
    }

    #[test]
    fn test_type_error_format() {
        let err = TypeError::new("mismatched types", Span::new(0, 5))
            .with_types(HlsType::Number, HlsType::String);
        let formatted = err.format("let x = \"hello\"");
        assert!(formatted.contains("error[E0308]"));
        assert!(formatted.contains("mismatched types"));
        assert!(formatted.contains("Number"));
        assert!(formatted.contains("String"));
    }

    #[test]
    fn test_type_errors_collection() {
        let mut errors = TypeErrors::default();
        assert!(errors.is_empty());
        errors.push(TypeError::new("err1", Span::default()));
        errors.push(TypeError::new("err2", Span::default()));
        assert!(errors.has_errors());
        assert_eq!(errors.errors.len(), 2);
    }

    #[test]
    fn test_type_check_valid_program() {
        let source = "let x: number = 42\nlet y = x + 1";
        let result = Compiler::type_check(source);
        assert!(result.is_ok());
    }

    #[test]
    fn test_type_check_mismatch_detected() {
        let source = "let x: number = \"hello\"";
        let result = Compiler::type_check(source);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(!errors.is_empty());
        assert!(errors.errors[0].message.contains("type mismatch"));
    }

    #[test]
    fn test_type_check_undefined_variable() {
        let source = "let x = undeclared_var";
        let result = Compiler::type_check(source);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(
            errors.errors[0].message.contains("undefined")
                || errors.errors[0].message.contains("Undefined")
        );
    }

    #[test]
    fn test_type_check_function_arg_count() {
        let source = "fn add(a: number, b: number) -> number {\n  return a + b\n}\nadd(1)";
        let result = Compiler::type_check(source);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.errors[0].message.contains("expected 2 arguments"));
    }

    #[test]
    fn test_type_check_function_return_type() {
        let source = "fn greet(name: string) -> number {\n  return name\n}";
        let result = Compiler::type_check(source);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.errors[0].message.contains("return type mismatch"));
    }

    #[test]
    fn test_type_check_navigate_requires_string() {
        let source = "navigate 42";
        let result = Compiler::type_check(source);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.errors[0].message.contains("navigate"));
    }

    #[test]
    fn test_type_check_multiple_errors() {
        // Two separate errors: undefined var and type mismatch
        let source = "let x: number = \"bad\"\nlet y = unknown_var";
        let result = Compiler::type_check(source);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.errors.len() >= 2);
    }

    #[test]
    fn test_span_merge() {
        let s1 = Span::new(5, 10);
        let s2 = Span::new(8, 20);
        let merged = s1.merge(s2);
        assert_eq!(merged.start, 5);
        assert_eq!(merged.end, 20);
    }

    // ---- hostile-input bounds ----------------------------------------------

    /// Compile and, if it succeeded, check the program size cap.
    fn compile_bounded(source: &str) -> anyhow::Result<SpineBinary> {
        let result = Compiler::compile(source);
        if let Ok(binary) = &result {
            assert!(binary.instructions.len() <= MAX_PROGRAM_INSTRUCTIONS);
        }
        result
    }

    fn assert_limit_error(source: &str) {
        let err = Compiler::compile(source).expect_err("hostile input must be rejected");
        assert!(
            err.to_string().contains("exceeds limit"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_self_recursive_function_terminates() {
        let _ = compile_bounded("fn f() { f() }");
        let _ = compile_bounded("fn f() { f() }\nf()");
    }

    #[test]
    fn test_mutually_recursive_functions_terminate() {
        let _ = compile_bounded("fn a() { b() }\nfn b() { a() }\na()");
    }

    #[test]
    fn test_expression_recursion_terminates() {
        let _ = compile_bounded("fn f(x) { return f(x) }\nlet y = f(1)");
    }

    #[test]
    fn test_exponential_inlining_is_bounded() {
        let mut source = String::from("fn f0() { element e {} }\n");
        for k in 1..=40 {
            let prev = k - 1;
            source.push_str(&format!("fn f{k}() {{ f{prev}() f{prev}() f{prev}() }}\n"));
        }
        source.push_str("f40()\n");
        let _ = compile_bounded(&source);
    }

    #[test]
    fn test_nested_literal_for_unrolling_is_bounded() {
        let items: Vec<String> = (0..100).map(|i| i.to_string()).collect();
        let list = format!("[{}]", items.join(", "));
        let mut source = String::new();
        for name in ["a", "b", "c", "d", "e", "f"] {
            source.push_str(&format!("for {name} in {list} {{\n"));
        }
        source.push_str("element x {}\n");
        for _ in 0..6 {
            source.push_str("}\n");
        }
        assert!(Compiler::compile(&source).is_err());
    }

    #[test]
    fn test_deep_parens_rejected() {
        let n = 100_000;
        let source = format!("let x = {}1{}", "(".repeat(n), ")".repeat(n));
        assert_limit_error(&source);
    }

    #[test]
    fn test_deep_lists_rejected() {
        let n = 100_000;
        let source = format!("let x = {}1{}", "[".repeat(n), "]".repeat(n));
        assert_limit_error(&source);
    }

    #[test]
    fn test_deep_not_rejected() {
        let source = format!("let x = {}true", "!".repeat(100_000));
        assert_limit_error(&source);
    }

    #[test]
    fn test_deep_reason_rejected() {
        let n = 30_000;
        let source = format!("let x = {}1{}", "reason(".repeat(n), ")".repeat(n));
        assert_limit_error(&source);
    }

    #[test]
    fn test_deep_reason_unclosed_is_fast() {
        let source = format!("let x = {}y", "reason(".repeat(30_000));
        assert!(Compiler::compile(&source).is_err());
    }

    #[test]
    fn test_long_operator_chain_rejected() {
        let source = format!("let x = 1{}", "+1".repeat(100_000));
        assert_limit_error(&source);
    }

    #[test]
    fn test_operator_chain_cap_is_exact() {
        let ok = format!("let x = 1{}", "+1".repeat(MAX_CHAIN_OPERANDS - 1));
        assert!(Compiler::compile(&ok).is_ok());
        let too_long = format!("let x = 1{}", "+1".repeat(MAX_CHAIN_OPERANDS));
        assert_limit_error(&too_long);
    }

    #[test]
    fn test_deep_blocks_rejected() {
        let n = 1_000;
        let source = format!("{}{}", "element a {".repeat(n), "}".repeat(n));
        assert_limit_error(&source);
    }

    #[test]
    fn test_source_too_large_rejected() {
        let source = " ".repeat(MAX_SOURCE_BYTES + 1);
        let err = Compiler::compile(&source).expect_err("oversized source must be rejected");
        assert!(err.to_string().contains("too large"));
    }

    #[test]
    fn concurrent_compiles_do_not_share_element_ids() {
        let source = "element a { element b { element c {} } element d {} }\nelement e {}";
        let expected = Compiler::compile(source).unwrap();
        let ids = |binary: &SpineBinary| -> Vec<u32> {
            binary
                .instructions
                .iter()
                .filter_map(|i| match i {
                    Instruction::DefineElement { id, .. } => Some(*id),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(ids(&expected), vec![1, 2, 3, 4, 5]);
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let expected = expected.clone();
                std::thread::spawn(move || {
                    for _ in 0..200 {
                        assert_eq!(Compiler::compile(source).unwrap(), expected);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }

    fn def(id: u32, tag: &str) -> Instruction {
        Instruction::DefineElement {
            id,
            tag: tag.to_string(),
        }
    }

    fn push_str(s: &str) -> Instruction {
        Instruction::Push(serde_json::Value::String(s.to_string()))
    }

    fn set_attr(id: u32, key: &str) -> Instruction {
        Instruction::SetAttributeFromStack {
            id,
            key: key.to_string(),
        }
    }

    #[test]
    fn test_element_attributes_and_child_compile() {
        let source = r#"
            element div {
                attribute class "box"
                attribute title "hi"
                element span {}
            }
        "#;
        let binary = Compiler::compile(source).unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                def(1, "div"),
                push_str("box"),
                set_attr(1, "class"),
                push_str("hi"),
                set_attr(1, "title"),
                def(2, "span"),
                Instruction::AddChild {
                    parent_id: 1,
                    child_id: 2
                },
            ]
        );
    }

    #[test]
    fn test_interleaved_attributes_and_children_keep_their_orders() {
        let source = r#"
            element p {
                attribute a "1"
                element q {}
                attribute b "2"
                element r {}
                attribute c "3"
            }
        "#;
        let statements = parse_source(source).unwrap();
        assert_eq!(statements.len(), 1);
        match &statements[0] {
            HlsStatement::Element {
                attributes,
                children,
                events,
                ..
            } => {
                let keys: Vec<&str> = attributes.iter().map(|(k, _)| k.as_str()).collect();
                assert_eq!(keys, vec!["a", "b", "c"]);
                let tags: Vec<&str> = children
                    .iter()
                    .map(|c| match c {
                        HlsStatement::Element { tag, .. } => tag.as_str(),
                        _ => "?",
                    })
                    .collect();
                assert_eq!(tags, vec!["q", "r"]);
                assert!(events.is_empty());
            }
            other => panic!("expected an element, got {other:?}"),
        }
        let binary = Compiler::compile(source).unwrap();
        let keys: Vec<&str> = binary
            .instructions
            .iter()
            .filter_map(|i| match i {
                Instruction::SetAttributeFromStack { key, .. } => Some(key.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(keys, vec!["a", "b", "c"]);
    }

    #[test]
    fn test_attribute_with_expression_value() {
        // Constant folding makes `1 + 2` a single push of 3.
        let binary = Compiler::compile("element d { attribute width 1 + 2 }").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                def(1, "d"),
                Instruction::Push(serde_json::json!(3.0)),
                set_attr(1, "width"),
            ]
        );
        // A variable is loaded.
        let binary = Compiler::compile("let w = 5\nelement d { attribute width w }").unwrap();
        assert!(binary
            .instructions
            .contains(&Instruction::Load("w".to_string())));
    }

    #[test]
    fn test_attribute_value_is_type_checked() {
        let err = Compiler::compile("element d { attribute width missing }")
            .expect_err("an undefined variable in an attribute must be refused");
        assert!(err.to_string().contains("Undefined variable"), "{err}");
        let errors = Compiler::type_check("element d { attribute width missing }")
            .expect_err("type_check must see the attribute too");
        assert!(errors.has_errors());
    }

    #[test]
    fn test_attribute_uses_unrolled_loop_variable() {
        let source = r#"for c in ["a", "b"] { element e { attribute id c } }"#;
        let binary = Compiler::compile(source).unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                def(1, "e"),
                push_str("a"),
                set_attr(1, "id"),
                def(2, "e"),
                push_str("b"),
                set_attr(2, "id"),
            ]
        );
    }

    #[test]
    fn test_top_level_attribute_is_not_a_statement() {
        // `attribute` exists only inside an element body, and input that
        // is not a statement is an error, not a silently shorter program.
        let err = Compiler::compile("attribute x \"y\"").unwrap_err();
        assert!(err.to_string().contains("byte 0: not a statement"), "{err}");
        let err = Compiler::compile("element a {}\nattribute x \"y\"\nelement b {}").unwrap_err();
        assert!(err.to_string().contains("not a statement"), "{err}");
        assert!(Compiler::type_check("let x = 1\n???").is_err());
        // Trailing whitespace and comments are not leftover input.
        assert!(Compiler::compile("element a {}\n// done\n  \n").is_ok());
    }

    #[test]
    fn test_empty_string_literal() {
        let binary = Compiler::compile("let s = \"\"").unwrap();
        assert_eq!(
            binary.instructions,
            vec![push_str(""), Instruction::Store("s".to_string())]
        );
        let binary = Compiler::compile("element d { attribute title \"\" }").unwrap();
        assert_eq!(
            binary.instructions,
            vec![def(1, "d"), push_str(""), set_attr(1, "title")]
        );
    }

    #[test]
    fn test_many_attribute_lines_are_refused() {
        // Far past the source size limit.
        let mut source = String::from("element a {\n");
        for _ in 0..100_000 {
            source.push_str("attribute a 1\n");
        }
        source.push('}');
        let err = Compiler::compile(&source).expect_err("must be refused");
        assert!(err.to_string().contains("too large"), "{err}");
    }

    #[test]
    fn test_attribute_instructions_count_against_the_program_limit() {
        // Under the source size limit, but each attribute is 40 instructions.
        let line = format!("attribute a x{}\n", "+x".repeat(19));
        let mut source = String::from("let x = 1\nelement a {\n");
        for _ in 0..4_000 {
            source.push_str(&line);
        }
        source.push('}');
        assert!(source.len() < MAX_SOURCE_BYTES);
        let err = Compiler::compile(&source).expect_err("must be refused");
        assert!(err.to_string().contains("too large"), "{err}");
    }

    #[test]
    fn test_deep_attribute_expression_rejected() {
        let n = 1_000;
        let source = format!(
            "element a {{ attribute x {}1{} }}",
            "(".repeat(n),
            ")".repeat(n)
        );
        assert_limit_error(&source);
    }

    #[test]
    fn test_moderate_program_still_compiles() {
        let sum = format!("1{}", "+1".repeat(19));
        let source = format!(
            "let a = ((((((((((1 + 2))))))))))\nlet b = {sum}\nfn add(x, y) {{\n  return x + y\n}}\nelement div {{\n  text add(10, 20)\n}}\n"
        );
        let binary = Compiler::compile(&source).unwrap();
        let has_push = |n: f64| {
            binary
                .instructions
                .iter()
                .any(|i| matches!(i, Instruction::Push(v) if v.as_f64() == Some(n)))
        };
        assert!(has_push(3.0));
        assert!(has_push(20.0));
        assert!(has_push(30.0));
        assert!(!binary
            .instructions
            .iter()
            .any(|i| matches!(i, Instruction::Call { .. })));
    }

    // ---- parameters, return values, calls --------------------------------

    fn num(n: f64) -> Instruction {
        Instruction::Push(serde_json::json!(n))
    }

    fn null() -> Instruction {
        Instruction::Push(serde_json::Value::Null)
    }

    fn store(name: &str) -> Instruction {
        Instruction::Store(name.to_string())
    }

    fn load(name: &str) -> Instruction {
        Instruction::Load(name.to_string())
    }

    fn store_local(name: &str) -> Instruction {
        Instruction::StoreLocal(name.to_string())
    }

    fn load_local(name: &str) -> Instruction {
        Instruction::LoadLocal(name.to_string())
    }

    /// The call is inlined: `add(1, 2)` is folded to 3 before any code is
    /// generated, and the function is only defined.
    #[test]
    fn test_inlined_call_expression_gives_its_value_and_defines_the_function() {
        let binary = Compiler::compile("fn add(a, b) { return a + b }\nlet x = add(1, 2)").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                Instruction::Jump(7),
                store_local("b"),
                store_local("a"),
                load_local("a"),
                load_local("b"),
                Instruction::BinOp(ProtocolBinOp::Add),
                Instruction::Return,
                num(3.0),
                store("x"),
            ]
        );
        assert_eq!(binary.exported_functions.get("add"), Some(&1));
    }

    /// The same call, kept a call because the body is two statements: the
    /// arguments are pushed in order and popped into the parameters in reverse.
    #[test]
    fn test_call_expression_that_is_not_inlined_pushes_arguments_and_keeps_the_result() {
        let source = "fn add(a, b) {\n  let s = a + b\n  return s\n}\nlet x = add(1, 2)";
        let binary = Compiler::compile(source).unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                Instruction::Jump(9),
                store_local("b"),
                store_local("a"),
                load_local("a"),
                load_local("b"),
                Instruction::BinOp(ProtocolBinOp::Add),
                store_local("s"),
                load_local("s"),
                Instruction::Return,
                num(1.0),
                num(2.0),
                Instruction::CallTarget(1),
                store("x"),
            ]
        );
    }

    /// A recursive function is a real call, to itself and from the caller.
    #[test]
    fn test_recursive_function_is_a_call_with_stores_at_its_start() {
        let source = "fn fact(n) {\n  if n <= 1 {\n    return 1\n  }\n  return n * fact(n - 1)\n}\nlet r = fact(3)";
        let binary = Compiler::compile(source).unwrap();
        // After the function: `Push 3`, `CallTarget`, `Store r`.
        assert_eq!(
            binary.instructions[0],
            Instruction::Jump(binary.instructions.len() - 3)
        );
        assert_eq!(binary.instructions[1], store_local("n"));
        let calls = binary
            .instructions
            .iter()
            .filter(|i| matches!(i, Instruction::CallTarget(1)))
            .count();
        assert_eq!(calls, 2, "one call inside the body, one from the caller");
        assert!(!binary
            .instructions
            .iter()
            .any(|i| matches!(i, Instruction::Call { .. })));
    }

    #[test]
    fn test_parameters_are_stored_in_reverse_order() {
        let source = "fn f(a, b, c) {\n  let s = a\n  let t = b\n  return c\n}\nlet x = f(1, 2, 3)";
        let binary = Compiler::compile(source).unwrap();
        assert_eq!(
            binary.instructions[1..4],
            [store_local("c"), store_local("b"), store_local("a")]
        );
    }

    #[test]
    fn test_call_statement_pops_the_value_the_call_leaves() {
        let binary = Compiler::compile("fn f() { return 1 }\nf()").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                Instruction::Jump(3),
                num(1.0),
                Instruction::Return,
                Instruction::CallTarget(1),
                Instruction::Pop,
            ]
        );
    }

    #[test]
    fn test_function_without_return_pushes_null() {
        let binary = Compiler::compile("fn g() { let a = 1 }\nlet v = g()").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                Instruction::Jump(5),
                num(1.0),
                store_local("a"),
                null(),
                Instruction::Return,
                Instruction::CallTarget(1),
                store("v"),
            ]
        );
    }

    #[test]
    fn test_bare_return_in_a_function_pushes_null() {
        let binary = Compiler::compile("fn h() { return }\nlet v = h()").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                Instruction::Jump(3),
                null(),
                Instruction::Return,
                Instruction::CallTarget(1),
                store("v"),
            ]
        );
    }

    /// At the top level `return` is unchanged: it ends the program, and the
    /// backend ends it when there is no caller.
    #[test]
    fn test_top_level_return_is_unchanged() {
        let binary = Compiler::compile("let a = 1\nreturn").unwrap();
        assert_eq!(
            binary.instructions,
            vec![num(1.0), store("a"), Instruction::Return]
        );
    }

    /// A call statement that is inlined leaves nothing: no call, no `Pop`.
    #[test]
    fn test_inlined_call_statement_leaves_no_value() {
        let binary = Compiler::compile("state n = 0\nfn inc(by) { n = n + by }\ninc(2)").unwrap();
        assert!(!binary
            .instructions
            .iter()
            .any(|i| matches!(i, Instruction::CallTarget(_) | Instruction::Pop)));
        assert!(binary
            .instructions
            .contains(&Instruction::UpdateStateFromStack {
                name: "n".to_string()
            }));
    }

    #[test]
    fn test_call_with_too_few_arguments_is_an_error() {
        let err = Compiler::compile("fn add(a, b) { return a + b }\nlet x = add(1)")
            .expect_err("wrong arity");
        let msg = err.to_string();
        assert!(msg.contains("'add'"), "{msg}");
        assert!(msg.contains("expected 2 arguments, found 1"), "{msg}");
    }

    #[test]
    fn test_call_statement_with_too_many_arguments_is_an_error() {
        let err = Compiler::compile("fn f(a) { return a }\nf(1, 2)").expect_err("wrong arity");
        let msg = err.to_string();
        assert!(msg.contains("'f'"), "{msg}");
        assert!(msg.contains("expected 1 arguments, found 2"), "{msg}");
    }

    /// The count is checked for a function defined after the call too.
    #[test]
    fn test_forward_call_with_the_wrong_arity_is_an_error() {
        let err =
            Compiler::compile("let x = later(1, 2)\nfn later(a) {\n  let t = a\n  return t\n}")
                .expect_err("wrong arity");
        assert!(
            err.to_string().contains("expected 1 arguments, found 2"),
            "{err}"
        );
    }

    #[test]
    fn test_forward_call_gets_the_target_of_its_function() {
        let source = "let x = later(1)\nfn later(a) {\n  let t = a\n  return t\n}";
        let binary = Compiler::compile(source).unwrap();
        let target = *binary.exported_functions.get("later").unwrap();
        assert_eq!(binary.instructions[1], Instruction::CallTarget(target));
        assert_eq!(binary.instructions[target], store_local("a"));
    }

    /// A parameter, a `let` and a `for` variable are local: each is stored and
    /// loaded with the local instructions, and a name the function does not
    /// declare stays global (`Load`, and `UpdateStateFromStack` for an
    /// assignment). `state` and top-level `let` stay global.
    #[test]
    fn test_locals_use_local_instructions_and_other_names_stay_global() {
        let source =
            "state g = 1\nlet top = 2\nfn f(p) {\n  let l = p\n  g = l\n  text top\n}\nf(5)";
        let binary = Compiler::compile(source).unwrap();
        let ins = &binary.instructions;
        assert!(ins.contains(&store_local("p")));
        assert!(ins.contains(&load_local("p")));
        assert!(ins.contains(&store_local("l")));
        assert!(ins.contains(&load_local("l")));
        // The assignment to the global is not a local store.
        assert!(ins.contains(&Instruction::UpdateStateFromStack {
            name: "g".to_string()
        }));
        assert!(!ins.contains(&store_local("g")));
        assert!(ins.contains(&load("top")));
        assert!(!ins.contains(&load_local("top")));
        assert!(ins.contains(&store("top")));
        assert!(ins.contains(&Instruction::DeclareStateFromStack {
            name: "g".to_string()
        }));
    }

    /// An assignment to a name the function declared (here by `let`, after the
    /// assignment in source order) is a local store; a local shadows a global
    /// of the same name for the whole body.
    #[test]
    fn test_a_local_shadows_a_global_of_the_same_name() {
        let source = "let x = 1\nfn f() {\n  x = 2\n  let x = 3\n  return x\n}\nlet r = f()";
        let binary = Compiler::compile(source).unwrap();
        let ins = &binary.instructions;
        // `let x = 1` at the top is the only global store of `x`.
        assert_eq!(ins.iter().filter(|i| **i == store("x")).count(), 1);
        assert_eq!(ins.iter().filter(|i| **i == store_local("x")).count(), 2);
        assert!(ins.contains(&load_local("x")));
        assert!(!ins.contains(&load("x")));
    }

    /// A nested function does not see the locals of the one around it.
    #[test]
    fn test_a_nested_function_does_not_see_the_locals_of_its_enclosing_function() {
        let source = "let v = 0\nfn outer() {\n  let v = 1\n  fn inner() {\n    return v\n  }\n  return 2\n}";
        let binary = Compiler::compile(source).unwrap();
        // `v` is a local of `outer` only: `inner` reads the global `v`.
        assert!(binary.instructions.contains(&store_local("v")));
        assert!(binary.instructions.contains(&load("v")));
        assert!(!binary.instructions.contains(&load_local("v")));
    }

    /// A call to a function with a `let` stays a call, and so does any call
    /// made inside a function.
    #[test]
    fn test_a_function_with_a_local_is_not_inlined_and_nothing_is_inlined_in_a_function() {
        let binary = Compiler::compile("fn f() { let a = 1 }\nf()").unwrap();
        assert!(binary
            .instructions
            .iter()
            .any(|i| matches!(i, Instruction::CallTarget(_))));
        let source =
            "state n = 0\nfn inc(by) { n = n + by }\nfn h() {\n  inc(1)\n  return 0\n}\nh()";
        let binary = Compiler::compile(source).unwrap();
        let calls = binary
            .instructions
            .iter()
            .filter(|i| matches!(i, Instruction::CallTarget(_)))
            .count();
        assert_eq!(calls, 2, "h() from the top level and inc(1) from h");
    }

    #[test]
    fn test_mutually_recursive_functions_get_their_targets() {
        let source = "fn a() {\n  b()\n  return 1\n}\nfn b() {\n  a()\n  return 2\n}\na()";
        let binary = Compiler::compile(source).unwrap();
        let a = binary.exported_functions["a"];
        let b = binary.exported_functions["b"];
        assert!(binary.instructions.contains(&Instruction::CallTarget(a)));
        assert!(binary.instructions.contains(&Instruction::CallTarget(b)));
        assert!(!binary.instructions.contains(&Instruction::CallTarget(0)));
    }

    /// A name that is not a user function is a host built-in, as before.
    #[test]
    fn test_other_names_are_host_calls() {
        let binary = Compiler::compile("print(1)").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                num(1.0),
                Instruction::Call {
                    name: "print".to_string(),
                    num_args: 1
                },
                // A host call used as a statement discards its result.
                Instruction::Pop,
            ]
        );
    }

    #[test]
    fn test_render_with_parameters_is_an_error() {
        let err = Compiler::compile("fn render(x) {\n  element Root {}\n}").expect_err("params");
        assert!(
            err.to_string().contains("render takes no parameters"),
            "{err}"
        );
    }

    #[test]
    fn test_render_is_exported() {
        let binary = Compiler::compile("fn render() {\n  element Root {}\n}").unwrap();
        assert_eq!(binary.exported_functions.get("render"), Some(&1));
    }

    /// An inlined body that `return`s would end the program or leave a value,
    /// and one that writes to a parameter would write a variable the real
    /// call does not: both stay calls.
    #[test]
    fn test_calls_are_not_inlined_where_that_would_differ() {
        let ret = Compiler::compile("fn f() { return 1 }\nf()").unwrap();
        assert!(ret.instructions.contains(&Instruction::CallTarget(1)));
        let write = Compiler::compile("state a = 0\nfn g(a) { a = 2 }\ng(1)").unwrap();
        assert!(write
            .instructions
            .iter()
            .any(|i| matches!(i, Instruction::CallTarget(_))));
    }

    // ---- else if ------------------------------------------------------------

    fn print_calls(binary: &SpineBinary) -> usize {
        binary
            .instructions
            .iter()
            .filter(|i| matches!(i, Instruction::Call { name, .. } if name == "print"))
            .count()
    }

    /// `else if` is sugar: the program has the instructions of the nested form.
    #[test]
    fn test_else_if_is_the_nested_form() {
        let flat = "state a = true\nstate b = false\n\
            if a { print(1) } else if b { print(2) } else { print(3) }";
        let nested = "state a = true\nstate b = false\n\
            if a { print(1) } else { if b { print(2) } else { print(3) } }";
        let flat = Compiler::compile(flat).unwrap();
        let nested = Compiler::compile(nested).unwrap();
        assert_eq!(flat.instructions, nested.instructions);
        assert_eq!(print_calls(&flat), 3);
        // Without a final `else` too, and with line breaks between the parts.
        let flat =
            "state a = true\nstate b = false\nif a {\n  print(1)\n}\nelse if b {\n  print(2)\n}";
        let nested =
            "state a = true\nstate b = false\nif a { print(1) } else { if b { print(2) } }";
        assert_eq!(
            Compiler::compile(flat).unwrap().instructions,
            Compiler::compile(nested).unwrap().instructions
        );
    }

    fn else_if_chain(links: usize) -> String {
        let mut source = String::from("state a = true\nif a { print(0) }");
        for i in 1..=links {
            source.push_str(&format!(" else if a {{ print({i}) }}"));
        }
        source.push_str(" else { print(99) }");
        source
    }

    /// A chain of 40 links is far past `MAX_PARSE_NESTING`: the links do not
    /// take a nesting level each.
    #[test]
    fn test_a_long_else_if_chain_compiles() {
        const { assert!(40 > MAX_PARSE_NESTING) };
        let binary = Compiler::compile(&else_if_chain(40)).unwrap();
        // The first `if`, 40 links and the last `else`.
        assert_eq!(print_calls(&binary), 42);
        assert!(Compiler::compile(&else_if_chain(MAX_ELSE_IF_LINKS)).is_ok());
    }

    #[test]
    fn test_an_else_if_chain_over_the_cap_is_refused() {
        assert_limit_error(&else_if_chain(MAX_ELSE_IF_LINKS + 1));
    }

    /// Real nesting is still bounded.
    #[test]
    fn test_nested_ifs_are_still_bounded() {
        let n = 1_000;
        let source = format!("state a = true\n{}{}", "if a {".repeat(n), "}".repeat(n));
        assert_limit_error(&source);
    }

    #[test]
    fn test_else_if_in_an_element_body() {
        let flat = "state a = true\nstate b = false\nelement Root {\n\
            if a { text \"x\" } else if b { text \"y\" } else { text \"z\" }\n}";
        let nested = "state a = true\nstate b = false\nelement Root {\n\
            if a { text \"x\" } else { if b { text \"y\" } else { text \"z\" } }\n}";
        let flat = Compiler::compile(flat).unwrap();
        let nested = Compiler::compile(nested).unwrap();
        assert_eq!(flat.instructions, nested.instructions);
        let texts = flat
            .instructions
            .iter()
            .filter(|i| matches!(i, Instruction::DefineElementFromStack { .. }))
            .count();
        assert_eq!(texts, 3);
    }

    /// An `else` that is not a block or an `else if` is still not a statement.
    #[test]
    fn test_a_malformed_else_is_still_refused() {
        assert!(Compiler::compile("state a = true\nif a { print(1) } else print(2)").is_err());
        assert!(Compiler::compile("state a = true\nif a { print(1) } else if a print(2)").is_err());
        assert!(
            Compiler::compile("state a = true\nif a { print(1) } elseif a { print(2) }").is_err()
        );
    }

    // ---- string + ------------------------------------------------------------

    #[test]
    fn test_two_string_literals_fold() {
        let binary = Compiler::compile("let x = \"a\" + \"b\"").unwrap();
        assert_eq!(
            binary.instructions,
            vec![push_str("ab"), Instruction::Store("x".to_string())]
        );
        let binary = Compiler::compile("let x = \"a\" + \"b\" + \"c\"").unwrap();
        assert_eq!(
            binary.instructions,
            vec![push_str("abc"), Instruction::Store("x".to_string())]
        );
    }

    #[test]
    fn test_string_plus_number_is_a_type_error() {
        for source in [
            "let x = \"a\" + 1",
            "let x = 1 + \"a\"",
            "let n = 1\nlet x = \"a\" + n",
        ] {
            let err = Compiler::compile(source).expect_err(source);
            assert!(err.to_string().contains("str"), "{source}: {err}");
        }
        // `str(x)` is the way, and numbers still add.
        assert!(Compiler::compile("let x = \"a\" + str(1)").is_ok());
        assert!(Compiler::compile("let x = 1 + 2").is_ok());
        // Other operators still want numbers.
        assert!(Compiler::compile("let x = \"a\" - \"b\"").is_err());
    }

    #[test]
    fn test_variables_concatenate() {
        let binary = Compiler::compile("let a = \"x\"\nlet b = \"y\"\nlet c = a + b").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                push_str("x"),
                Instruction::Store("a".to_string()),
                push_str("y"),
                Instruction::Store("b".to_string()),
                Instruction::Load("a".to_string()),
                Instruction::Load("b".to_string()),
                Instruction::BinOp(ProtocolBinOp::Add),
                Instruction::Store("c".to_string()),
            ]
        );
    }

    /// An operand of unknown type is accepted, as before.
    #[test]
    fn test_unknown_operands_of_plus_are_accepted() {
        assert!(Compiler::compile("fn f(p) {\n  let q = p + \"x\"\n}").is_ok());
        assert!(Compiler::compile("fn f(p) {\n  let q = p + 1\n}").is_ok());
        assert!(Compiler::compile("fn f(p, r) {\n  let q = p + r\n}").is_ok());
    }

    // ---- keyword-prefixed identifiers ----------------------------------------

    /// `true` and `false` are words: a name that starts with one is a name.
    /// Each used to be read as the boolean followed by leftover text.
    #[test]
    fn test_a_name_that_starts_with_true_or_false_is_a_variable() {
        for name in [
            "trueish",
            "false_count",
            "true1",
            "falsey",
            "true_",
            "falsehood",
        ] {
            let source = format!("let {name} = 5\nlet y = {name}");
            let binary = Compiler::compile(&source).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                binary.instructions,
                vec![
                    Instruction::Push(serde_json::json!(5.0)),
                    Instruction::Store(name.to_string()),
                    Instruction::Load(name.to_string()),
                    Instruction::Store("y".to_string()),
                ],
                "{name}"
            );
        }
        // The booleans themselves are still booleans, before a delimiter too.
        let binary = Compiler::compile("let a = true\nlet b = (false)\nlet c = [true]").unwrap();
        assert!(binary
            .instructions
            .contains(&Instruction::Push(serde_json::Value::Bool(true))));
        assert!(binary
            .instructions
            .contains(&Instruction::Push(serde_json::Value::Bool(false))));
        // `trueish` is a name even where an operator follows.
        assert!(Compiler::compile("let trueish = 1\nlet z = trueish + 1").is_ok());
    }

    /// Every other keyword needs a gap (whitespace, or `(` for `return` and
    /// the statement keywords) after it, or is only matched where the parser
    /// has first tried an assignment or a call to a longer name, so a name
    /// that starts with one is a name. `return` also checks the word end.
    #[test]
    fn test_a_name_that_starts_with_a_keyword_is_a_variable() {
        for source in [
            "let letter = 1\nletter = letter + 1",
            "let iffy = 1\niffy = 2",
            "let returned = 1\nreturned = 2",
            "let inner = 1\ninner = 2",
            "let forest = 1\nforest = 2",
            "let whiled = 1\nwhiled = 2",
            "let fnord = 1\nfnord = 2",
            "let statement = 1\nstatement = 2",
            "let elementary = 1\nelementary = 2",
            "let texture = 1\ntexture = 2\nelement Root {\n  text texture\n}",
            "let navigated = 1\nnavigated = 2",
            "let searching = 1\nsearching = 2",
            "let attributes = 1\nattributes = 2",
            "let capabilities = 1\ncapabilities = 2",
            "let nullable = 1\nnullable = 2",
            "let elsewhere = 1\nif elsewhere == 1 {\n  elsewhere = 2\n}\nelsewhere = 3",
            "let else_count = 1\nif else_count == 1 {\n  else_count = 2\n}\nelse_count = 3",
            "fn format(a) {\n  let t = a\n  return t\n}\nformat(1)",
            "fn iffy(a) {\n  let t = a\n  return t\n}\niffy(1)",
            "fn returned(a) {\n  let t = a\n  return t\n}\nreturned(1)",
            "fn texture(a) {\n  let t = a\n  return t\n}\ntexture(1)",
        ] {
            assert!(Compiler::compile(source).is_ok(), "{source}");
        }
        // `format(1)` is a call to the user function, not a `for`.
        let binary =
            Compiler::compile("fn format(a) {\n  let t = a\n  return t\n}\nformat(1)").unwrap();
        assert!(binary
            .instructions
            .iter()
            .any(|i| matches!(i, Instruction::CallTarget(_))));
        // The keywords still work with their gap.
        assert!(Compiler::compile("let x = 1\nreturn(x)").is_ok());
        assert!(Compiler::compile("return").is_ok());
    }

    // ---- list and object literals over the host's argument cap ----------------

    fn host_calls(binary: &SpineBinary) -> Vec<(String, usize)> {
        binary
            .instructions
            .iter()
            .filter_map(|i| match i {
                Instruction::Call { name, num_args } => Some((name.clone(), *num_args)),
                _ => None,
            })
            .collect()
    }

    fn list_source(n: usize) -> String {
        let items: Vec<String> = (0..n).map(|i| i.to_string()).collect();
        format!("let xs = [{}]", items.join(", "))
    }

    #[test]
    fn test_a_list_that_fits_one_call_is_one_call() {
        for n in [0, 1, MAX_HOST_CALL_ARGS] {
            let binary = Compiler::compile(&list_source(n)).unwrap();
            assert_eq!(host_calls(&binary), vec![("list".to_string(), n)], "{n}");
        }
    }

    #[test]
    fn test_a_longer_list_is_built_in_chunks_and_joined() {
        let call = |name: &str, n: usize| (name.to_string(), n);
        let binary = Compiler::compile(&list_source(MAX_HOST_CALL_ARGS + 1)).unwrap();
        assert_eq!(
            host_calls(&binary),
            vec![call("list", 32), call("list", 1), call("$concat", 2)]
        );
        let binary = Compiler::compile(&list_source(70)).unwrap();
        assert_eq!(
            host_calls(&binary),
            vec![
                call("list", 32),
                call("list", 32),
                call("$concat", 2),
                call("list", 6),
                call("$concat", 2),
            ]
        );
        // The items keep their order: the pushes are 0, 1, 2, ... 69.
        let pushed: Vec<f64> = binary
            .instructions
            .iter()
            .filter_map(|i| match i {
                Instruction::Push(v) => v.as_f64(),
                _ => None,
            })
            .collect();
        assert_eq!(pushed, (0..70).map(f64::from).collect::<Vec<_>>());
    }

    #[test]
    fn test_a_larger_object_is_built_in_chunks_and_merged() {
        let call = |name: &str, n: usize| (name.to_string(), n);
        let object = |n: usize| {
            let pairs: Vec<String> = (0..n).map(|i| format!("k{i}: {i}")).collect();
            format!("let o = {{{}}}", pairs.join(", "))
        };
        let binary = Compiler::compile(&object(16)).unwrap();
        assert_eq!(host_calls(&binary), vec![call("object", 32)]);
        let binary = Compiler::compile(&object(40)).unwrap();
        assert_eq!(
            host_calls(&binary),
            vec![
                call("object", 32),
                call("object", 32),
                call("$merge", 2),
                call("object", 16),
                call("$merge", 2),
            ]
        );
        assert!(Compiler::compile(&object(MAX_OBJECT_PAIRS)).is_ok());
        assert_eq!(MAX_OBJECT_PAIRS, 256);
    }

    #[test]
    fn test_the_chunk_joiners_cannot_be_named_in_a_program() {
        assert!(parse_source("let x = $concat([1], [2])").is_err());
        assert!(parse_source("$merge({}, {})").is_err());
    }

    // ---- the loop variable of a unrolled `for` --------------------------------

    fn loads(binary: &SpineBinary, name: &str) -> usize {
        binary
            .instructions
            .iter()
            .filter(|i| matches!(i, Instruction::Load(n) | Instruction::LoadLocal(n) if n == name))
            .count()
    }

    fn pushes(binary: &SpineBinary, n: f64) -> usize {
        binary
            .instructions
            .iter()
            .filter(|i| matches!(i, Instruction::Push(v) if v.as_f64() == Some(n)))
            .count()
    }

    #[test]
    fn test_the_loop_variable_is_substituted_inside_a_while() {
        let binary =
            Compiler::compile("let c = false\nfor i in [7, 8] {\n  while c {\n    text i\n  }\n}")
                .unwrap();
        assert_eq!(loads(&binary, "i"), 0);
        assert_eq!(pushes(&binary, 7.0), 1);
        assert_eq!(pushes(&binary, 8.0), 1);
    }

    #[test]
    fn test_the_loop_variable_is_substituted_inside_a_nested_for() {
        let binary =
            Compiler::compile("for i in [3, 4] {\n  for j in [5] {\n    text i\n  }\n}").unwrap();
        assert_eq!(loads(&binary, "i"), 0);
        assert_eq!(pushes(&binary, 3.0), 1);
        assert_eq!(pushes(&binary, 4.0), 1);
        // The inner list is substituted too.
        let binary =
            Compiler::compile("for i in [3] {\n  for j in [i] {\n    text j\n  }\n}").unwrap();
        assert_eq!(loads(&binary, "i"), 0);
        assert_eq!(loads(&binary, "j"), 0);
        assert_eq!(pushes(&binary, 3.0), 1);
    }

    /// An inner `for` over the same name declares a new variable: inside it
    /// the name is the inner one, not the outer item.
    #[test]
    fn test_an_inner_for_with_the_same_name_shadows_the_outer_one() {
        let binary =
            Compiler::compile("for i in [1] {\n  for i in [5] {\n    text i\n  }\n}").unwrap();
        assert_eq!(pushes(&binary, 5.0), 1);
        assert_eq!(pushes(&binary, 1.0), 0);
    }

    #[test]
    fn test_the_loop_variable_is_substituted_in_if_and_element_bodies() {
        let source = "let c = true
for i in [9] {
  if c {
    text i
  } else {
    element e {
      attribute n i
      text i
    }
  }
}";
        let binary = Compiler::compile(source).unwrap();
        assert_eq!(loads(&binary, "i"), 0);
        assert_eq!(pushes(&binary, 9.0), 3);
    }

    /// A nested function does not see the loop variable (no closures): its
    /// body is left as written, so the name there is a global, not the item.
    #[test]
    fn test_a_nested_function_is_not_given_the_loop_variable() {
        let binary = Compiler::compile("for i in [1] {\n  fn g() {\n    return i\n  }\n}").unwrap();
        assert_eq!(loads(&binary, "i"), 1);
    }

    #[test]
    fn test_assigning_or_redeclaring_the_loop_variable_is_refused() {
        for source in [
            "for i in [1, 2] {\n  i = i + 1\n}",
            "for i in [1, 2] {\n  let i = 5\n}",
            "let c = false\nfor i in [1] {\n  while c {\n    i = 2\n  }\n}",
            "let c = false\nfor i in [1] {\n  if c {\n    let i = 2\n  }\n}",
            "for i in [1] {\n  for j in [2] {\n    i = 3\n  }\n}",
            "fn f() {\n  for i in [1] {\n    i = 2\n  }\n}",
        ] {
            let err = Compiler::compile(source).expect_err(source);
            assert!(
                err.to_string().contains("loop variable 'i'"),
                "{source}: {err}"
            );
        }
        // Writing another variable, or a same-named one in a nested function
        // (its own scope), is fine.
        assert!(Compiler::compile("let t = 0\nfor i in [1, 2] {\n  t = t + i\n}").is_ok());
        assert!(Compiler::compile("for i in [1] {\n  fn g() {\n    i = 2\n  }\n}").is_ok());
    }

    #[test]
    fn test_a_function_with_a_while_is_not_inlined() {
        let binary =
            Compiler::compile("let c = false\nfn f(n) {\n  while c {\n    text n\n  }\n}\nf(5)")
                .unwrap();
        assert!(binary
            .instructions
            .iter()
            .any(|i| matches!(i, Instruction::CallTarget(_))));
        // Nothing else of the old behaviour changes: a small body is inlined.
        let binary = Compiler::compile("fn g(n) {\n  text n\n}\ng(5)").unwrap();
        assert!(!binary
            .instructions
            .iter()
            .any(|i| matches!(i, Instruction::CallTarget(_))));
    }

    // ---- the type checker and locals -----------------------------------------

    /// A read of a name the function declares later is its local, as code
    /// generation sees it, so it is not typed against the global.
    #[test]
    fn test_a_read_before_a_later_let_is_typed_as_the_local() {
        // `x` is a number globally, but here it is the local declared below.
        let source = "let x = 1\nfn f() {\n  let s: string = x\n  let x = \"hi\"\n  return x\n}";
        assert!(Compiler::compile(source).is_ok());
        assert!(Compiler::type_check(source).is_ok());
        // Assigning a local before its `let` is accepted for the same reason.
        let source = "fn f() {\n  y = 1\n  let y = 2\n}";
        assert!(Compiler::compile(source).is_ok());
        assert!(Compiler::type_check(source).is_ok());
        // After its `let`, the local has its own type again.
        let source = "let x = 1\nfn f() {\n  let x = \"hi\"\n  let n: number = x\n}";
        assert!(Compiler::compile(source).is_err());
    }

    #[test]
    fn test_globals_and_parameters_keep_their_types_in_a_function() {
        // No local of that name: the global's type is used.
        let source = "let x = 1\nfn f() {\n  let s: string = x\n}";
        assert!(Compiler::compile(source).is_err());
        assert!(Compiler::type_check(source).is_err());
        // A parameter has its declared type from the first statement.
        let source = "fn f(p: number) {\n  let s: string = p\n}";
        assert!(Compiler::compile(source).is_err());
        // A `for` variable of the function is a local too.
        assert!(Compiler::compile(
            "let i = 1\nfn f() {\n  let s: string = i\n  for i in [1] {\n    text i\n  }\n}"
        )
        .is_ok());
    }

    // ---- the conditional expression ------------------------------------------

    #[test]
    fn test_a_ternary_parses_at_the_lowest_precedence_and_to_the_right() {
        match parse_let_value("a || b ? 1 : 2") {
            HlsExpr::Ternary { condition, .. } => {
                assert!(matches!(
                    *condition,
                    HlsExpr::BinOp {
                        op: ProtocolBinOp::Or,
                        ..
                    }
                ));
            }
            other => panic!("{other:?}"),
        }
        // `a ? 1 : b ? 2 : 3` is `a ? 1 : (b ? 2 : 3)`.
        match parse_let_value("a ? 1 : b ? 2 : 3") {
            HlsExpr::Ternary {
                then_expr,
                else_expr,
                ..
            } => {
                assert!(matches!(*then_expr, HlsExpr::NumberLit(_)));
                assert!(matches!(*else_expr, HlsExpr::Ternary { .. }));
            }
            other => panic!("{other:?}"),
        }
        // A ternary may be the middle branch of another.
        match parse_let_value("a ? b ? 1 : 2 : 3") {
            HlsExpr::Ternary { then_expr, .. } => {
                assert!(matches!(*then_expr, HlsExpr::Ternary { .. }));
            }
            other => panic!("{other:?}"),
        }
        // Arithmetic and comparison bind tighter.
        match parse_let_value("a + 1 > 2 ? 1 + 1 : 2 * 3") {
            HlsExpr::Ternary {
                condition,
                then_expr,
                else_expr,
            } => {
                assert!(matches!(*condition, HlsExpr::BinOp { .. }));
                assert!(matches!(*then_expr, HlsExpr::BinOp { .. }));
                assert!(matches!(*else_expr, HlsExpr::BinOp { .. }));
            }
            other => panic!("{other:?}"),
        }
        // Whitespace and newlines around `?` and `:`.
        assert!(matches!(
            parse_let_value("a\n  ? 1\n  : 2"),
            HlsExpr::Ternary { .. }
        ));
    }

    #[test]
    fn test_a_ternary_does_not_collide_with_object_literals() {
        match parse_let_value("{a: c ? 1 : 2, b: 3}") {
            HlsExpr::Object(pairs) => {
                assert_eq!(pairs.len(), 2);
                assert!(matches!(pairs[0].1, HlsExpr::Ternary { .. }));
                assert!(matches!(pairs[1].1, HlsExpr::NumberLit(_)));
            }
            other => panic!("{other:?}"),
        }
        // An object as a branch, and as the whole value of a pair.
        assert!(matches!(
            parse_let_value("c ? {a: 1} : {b: 2}"),
            HlsExpr::Ternary { .. }
        ));
        assert!(matches!(
            parse_let_value("{a: c ? {x: 1} : {y: 2}}"),
            HlsExpr::Object(_)
        ));
        // And with a type annotation, which also uses `:`.
        assert!(parse_source("let n: number = c ? 1 : 2").is_ok());
    }

    #[test]
    fn test_a_ternary_needs_both_branches() {
        for source in [
            "let v = c ? 1",
            "let v = c ? 1 :",
            "let v = c ? : 2",
            "let v = c ?",
        ] {
            assert!(parse_source(source).is_err(), "{source}");
        }
    }

    #[test]
    fn test_a_chain_of_ternaries_is_bounded_by_the_nesting_limit() {
        let chain = |n: usize| format!("let v = {}1", "c ? 1 : ".repeat(n));
        assert!(parse_source(&chain(10)).is_ok());
        let err = parse_source(&chain(100)).expect_err("too deep");
        assert!(err.contains("exceeds limit"), "{err}");
    }

    #[test]
    fn test_a_ternary_compiles_to_jumps_and_runs_only_one_branch() {
        let binary = Compiler::compile("let c = true\nlet x = c ? 1 : 2").unwrap();
        assert_eq!(
            binary.instructions,
            vec![
                Instruction::Push(serde_json::Value::Bool(true)),
                Instruction::Store("c".to_string()),
                Instruction::Load("c".to_string()),
                Instruction::JumpIfNot(6),
                Instruction::Push(serde_json::json!(1.0)),
                Instruction::Jump(7),
                Instruction::Push(serde_json::json!(2.0)),
                Instruction::Store("x".to_string()),
            ]
        );
        // Nested in the else branch.
        let binary = Compiler::compile("let c = true\nlet x = c ? 1 : c ? 2 : 3").unwrap();
        let jumps = binary
            .instructions
            .iter()
            .filter(|i| matches!(i, Instruction::JumpIfNot(_)))
            .count();
        assert_eq!(jumps, 2);
    }

    #[test]
    fn test_a_ternary_with_a_constant_condition_is_folded() {
        let only = |source: &str, n: f64| {
            let binary = Compiler::compile(source).unwrap();
            assert_eq!(
                binary.instructions,
                vec![
                    Instruction::Push(serde_json::json!(n)),
                    Instruction::Store("x".to_string()),
                ],
                "{source}"
            );
        };
        only("let x = true ? 1 : 2", 1.0);
        only("let x = false ? 1 : 2", 2.0);
        only("let x = 5 ? 1 : 2", 1.0);
        only("let x = 0 ? 1 : 2", 2.0);
        only("let x = \"a\" ? 1 : 2", 1.0);
        only("let x = \"\" ? 1 : 2", 2.0);
        only("let x = 1 < 2 ? 1 : 2", 1.0);
    }

    #[test]
    fn test_ternary_types() {
        // The same type on both branches is that type.
        assert!(Compiler::compile("let c = true\nlet a: number = c ? 1 : 2").is_ok());
        assert!(Compiler::compile("let c = true\nlet a: string = c ? 1 : 2").is_err());
        // Different types are unknown, which any annotation accepts.
        assert!(Compiler::compile("let c = true\nlet a: string = c ? 1 : \"x\"").is_ok());
        assert!(Compiler::compile("let c = true\nlet a: number = c ? 1 : \"x\"").is_ok());
        // Every part is checked: an undefined name in a branch is an error.
        assert!(Compiler::compile("let c = true\nlet a = c ? 1 : nope").is_err());
        assert!(Compiler::compile("let c = true\nlet a = c ? nope : 1").is_err());
        assert!(Compiler::compile("let a = nope ? 1 : 2").is_err());
        // `+` of a string and a number inside a branch is still refused.
        assert!(Compiler::compile("let c = true\nlet a = c ? \"a\" + 1 : 2").is_err());
    }

    #[test]
    fn test_the_parameter_of_a_function_is_substituted_in_a_ternary() {
        // Inlined, the argument replaces the parameter in every position (the
        // definition itself keeps its own `LoadLocal`s, so count the pushes).
        let binary = Compiler::compile(
            "let c = true\nfn pick(a, b) { return c ? a : b }\nlet r = pick(1, 2)",
        )
        .unwrap();
        assert_eq!(pushes(&binary, 1.0), 1);
        assert_eq!(pushes(&binary, 2.0), 1);
        assert!(!binary
            .instructions
            .iter()
            .any(|i| matches!(i, Instruction::CallTarget(_))));
    }

    // ---- `++`, nested function type context, hidden `for` variables ----------

    #[test]
    fn test_double_plus_parses_as_concat_and_plus_as_add() {
        assert!(matches!(
            parse_let_value("a ++ b"),
            HlsExpr::BinOp {
                op: ProtocolBinOp::Concat,
                ..
            }
        ));
        assert!(matches!(
            parse_let_value("a+b"),
            HlsExpr::BinOp {
                op: ProtocolBinOp::Add,
                ..
            }
        ));
        // Left-associative, like `+`.
        match parse_let_value("a ++ b ++ c") {
            HlsExpr::BinOp {
                left,
                op: ProtocolBinOp::Concat,
                ..
            } => assert!(matches!(
                *left,
                HlsExpr::BinOp {
                    op: ProtocolBinOp::Concat,
                    ..
                }
            )),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn test_double_plus_of_two_strings_is_folded_and_is_a_string() {
        let binary = Compiler::compile("let s = \"a\" ++ \"b\"").unwrap();
        assert!(binary
            .instructions
            .contains(&Instruction::Push(serde_json::json!("ab"))));
        assert!(Compiler::compile("let s: string = \"n=\" ++ 1").is_ok());
        assert!(Compiler::compile("let n: number = \"n=\" ++ 1").is_err());
    }

    #[test]
    fn test_a_nested_function_does_not_see_the_locals_around_it() {
        // As for a top-level function reading a name declared nowhere.
        assert!(Compiler::compile("fn f() {\n  return zzz\n}").is_err());
        let source = "fn outer() {\n  let a = 1\n  fn inner() {\n    return a\n  }\n}";
        assert!(Compiler::compile(source).is_err());
        assert!(Compiler::type_check(source).is_err());
        // A global is seen, with its own type, not the local's.
        let source = "let a = 1\nfn outer() {\n  let a = \"s\"\n  fn inner() {\n    let n: number = a\n  }\n}";
        assert!(Compiler::compile(source).is_ok());
        assert!(Compiler::type_check(source).is_ok());
        let source = "let a = 1\nfn outer() {\n  let a = \"s\"\n  fn inner() {\n    let s: string = a\n  }\n}";
        assert!(Compiler::compile(source).is_err());
        assert!(Compiler::type_check(source).is_err());
    }

    fn stores(binary: &SpineBinary, name: &str) -> usize {
        binary
            .instructions
            .iter()
            .filter(
                |i| matches!(i, Instruction::Store(n) | Instruction::StoreLocal(n) if n == name),
            )
            .count()
    }

    #[test]
    fn test_a_non_literal_for_item_is_bound_once_per_round() {
        let binary =
            Compiler::compile("let n = 1\nfor x in [n + 1, n + 2] {\n  text x\n  text x\n}")
                .unwrap();
        // One hidden global, stored once per round and read at each use of `x`.
        assert_eq!(stores(&binary, "$for0"), 2);
        assert_eq!(loads(&binary, "$for0"), 4);
        assert_eq!(loads(&binary, "x"), 0);
        assert!(binary
            .instructions
            .iter()
            .all(|i| !matches!(i, Instruction::StoreLocal(_) | Instruction::LoadLocal(_))));
        // A literal is still copied into each read: no hidden variable.
        let binary = Compiler::compile("for x in [1, \"a\", true] {\n  text x\n}").unwrap();
        assert_eq!(stores(&binary, "$for0"), 0);
    }

    #[test]
    fn test_the_hidden_for_variable_is_local_in_a_function() {
        let binary =
            Compiler::compile("fn f(n) {\n  for x in [n] {\n    text x\n  }\n}\nf(1)").unwrap();
        assert!(binary
            .instructions
            .contains(&Instruction::StoreLocal("$for0".to_string())));
        assert!(binary
            .instructions
            .contains(&Instruction::LoadLocal("$for0".to_string())));
        assert!(!binary
            .instructions
            .contains(&Instruction::Store("$for0".to_string())));
        // Each loop of one compilation gets its own name.
        let binary = Compiler::compile(
            "let n = 1\nfor x in [n] {\n  text x\n}\nfor y in [n] {\n  text y\n}",
        )
        .unwrap();
        assert_eq!(stores(&binary, "$for0"), 1);
        assert_eq!(stores(&binary, "$for1"), 1);
    }

    #[test]
    fn test_a_program_cannot_write_a_hidden_for_name() {
        assert!(Compiler::compile("let $for0 = 1").is_err());
    }

    // --- Event handlers: `on EVENT HANDLER` in an element body -------------

    fn events_of(source: &str) -> Vec<(String, String)> {
        let statements = parse_source(source).unwrap();
        let element = statements
            .iter()
            .find(|s| matches!(s, HlsStatement::Element { .. }));
        match element {
            Some(HlsStatement::Element { events, .. }) => events
                .iter()
                .map(|e| (e.event_type.clone(), e.handler.clone()))
                .collect(),
            _ => panic!("expected an element in {statements:?}"),
        }
    }

    const BUMP: &str = "state count = 0\nfn bump(ev) { count = count + ev }\nelement Button {\n  on click bump\n  text \"Add\"\n}\n";

    #[test]
    fn test_an_on_line_parses_into_an_event() {
        let source = "element Button {\n  on click bump\n  text \"Add\"\n  on submit send\n}";
        assert_eq!(
            events_of(source),
            vec![
                ("click".to_string(), "bump".to_string()),
                ("submit".to_string(), "send".to_string())
            ]
        );
    }

    #[test]
    fn test_an_on_line_is_an_attribute_and_exports_a_handler_entry() {
        let binary = Compiler::compile(BUMP).unwrap();
        let at = binary
            .instructions
            .iter()
            .position(|i| {
                matches!(i, Instruction::SetAttributeFromStack { key, .. } if key == "on:click")
            })
            .expect("the on:click attribute");
        assert_eq!(
            binary.instructions[at - 1],
            Instruction::Push(serde_json::Value::String("bump".to_string()))
        );
        // The handler body is emitted though nothing calls it: its entry is
        // the `StoreLocal` of its parameter.
        let body = binary.exported_functions["bump"];
        assert_eq!(
            binary.instructions[body],
            Instruction::StoreLocal("ev".to_string())
        );
        // The export a dispatcher calls: one argument is already on the
        // stack, the handler takes it.
        let entry = binary.exported_functions["on:bump"];
        assert_eq!(binary.instructions[entry], Instruction::CallTarget(body));
        // The handler's return value is dropped before the trampoline returns.
        assert_eq!(binary.instructions[entry + 1], Instruction::Pop);
        assert_eq!(binary.instructions[entry + 2], Instruction::Return);
    }

    #[test]
    fn test_a_handler_without_a_parameter_drops_the_payload() {
        let source = "fn ping() { emit(\"ping\", 1) }\nelement B {\n  on click ping\n}";
        let binary = Compiler::compile(source).unwrap();
        let body = binary.exported_functions["ping"];
        let entry = binary.exported_functions["on:ping"];
        assert_eq!(binary.instructions[entry], Instruction::Pop);
        assert_eq!(
            binary.instructions[entry + 1],
            Instruction::CallTarget(body)
        );
        assert_eq!(binary.instructions[entry + 2], Instruction::Pop);
        assert_eq!(binary.instructions[entry + 3], Instruction::Return);
    }

    #[test]
    fn test_a_handler_may_be_defined_after_its_element() {
        let source = "element B {\n  on click later\n}\nfn later(p) { let q = p }\n";
        let binary = Compiler::compile(source).unwrap();
        let body = binary.exported_functions["later"];
        let entry = binary.exported_functions["on:later"];
        assert_eq!(binary.instructions[entry], Instruction::CallTarget(body));
    }

    #[test]
    fn test_the_trampoline_is_jumped_over_by_the_top_level() {
        let binary = Compiler::compile(BUMP).unwrap();
        let entry = binary.exported_functions["on:bump"];
        assert_eq!(
            binary.instructions[entry - 1],
            Instruction::Jump(binary.instructions.len())
        );
    }

    #[test]
    fn test_the_later_on_line_for_an_event_wins() {
        let source = "fn a(p) { let q = p }\nfn b(p) { let q = p }\nelement B {\n  on click a\n  on click b\n}";
        assert_eq!(
            events_of(source),
            vec![("click".to_string(), "b".to_string())]
        );
        let binary = Compiler::compile(source).unwrap();
        let sets: Vec<usize> = binary
            .instructions
            .iter()
            .enumerate()
            .filter(|(_, i)| {
                matches!(i, Instruction::SetAttributeFromStack { key, .. } if key == "on:click")
            })
            .map(|(n, _)| n)
            .collect();
        assert_eq!(sets.len(), 1);
        assert_eq!(
            binary.instructions[sets[0] - 1],
            Instruction::Push(serde_json::Value::String("b".to_string()))
        );
        assert!(!binary.exported_functions.contains_key("on:a"));
    }

    #[test]
    fn test_render_cannot_be_an_event_handler() {
        let source = "fn render() {\n  element B {\n    on click render\n  }\n}";
        let msg = Compiler::compile(source)
            .expect_err("render as a handler")
            .to_string();
        assert!(
            msg.contains("'render' cannot be an event handler") && msg.contains("click"),
            "got: {msg}"
        );
    }

    #[test]
    fn test_unknown_nested_and_two_parameter_handlers_are_errors() {
        let err = Compiler::compile("element B {\n  on click nope\n}").expect_err("unknown");
        let msg = err.to_string();
        assert!(
            msg.contains("nope") && msg.contains("unknown"),
            "got: {msg}"
        );

        let nested =
            "fn outer() {\n  fn inner(p) { let q = p }\n  element B {\n    on click inner\n  }\n}";
        let msg = Compiler::compile(nested).expect_err("nested").to_string();
        assert!(
            msg.contains("inner") && msg.contains("nested"),
            "got: {msg}"
        );

        let two = "fn two(a, b) { let c = a }\nelement B {\n  on click two\n}";
        let msg = Compiler::compile(two).expect_err("two params").to_string();
        assert!(
            msg.contains("two") && msg.contains("parameters"),
            "got: {msg}"
        );

        // `type_check` reports them too.
        assert!(Compiler::type_check("element B {\n  on click nope\n}").is_err());
    }

    #[test]
    fn test_names_that_start_with_on_are_unaffected() {
        let source = "let once = 1\nonce = 2\nlet online = 3\nfn on(a) { return a }\nlet x = on(once)\nelement B {\n  text online\n}";
        assert!(Compiler::compile(source).is_ok());
        // An element body takes no assignment, with or without handlers.
        assert!(Compiler::compile("let once = 1\nelement B {\n  once = 2\n}").is_err());
        // `on` needs blanks and two words after it.
        assert!(Compiler::compile("element B {\n  online\n}").is_err());
        assert!(Compiler::compile("element B {\n  on click\n}").is_err());
    }

    #[test]
    fn test_a_program_without_handlers_exports_no_entries() {
        let binary =
            Compiler::compile("fn f(a) { let b = a }\nelement B {\n  text \"x\"\n}").unwrap();
        assert!(binary
            .exported_functions
            .keys()
            .all(|k| !k.starts_with("on:")));
    }
}
