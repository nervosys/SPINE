# Navigation & Unified Representations

## Navigating

```rust
client.navigate("https://example.com").await?;
```

## Getting Structured Content

```rust
let ur = client.get_ur().await?;
println!("Title: {}", ur.title);
for element in &ur.elements {
    match element {
        Element::Heading { level, text } => println!("H{}: {}", level, text),
        Element::Link { text, url } => println!("[{}]({})", text, url),
        Element::Text(t) => println!("{}", t),
        _ => {}
    }
}
```

The `UnifiedRepresentation` contains:

| Field      | Type                      | Description               |
| ---------- | ------------------------- | ------------------------- |
| `title`    | `String`                  | Page title                |
| `elements` | `Vec<Element>`            | Structured content tree   |
| `metadata` | `HashMap<String, String>` | Meta tags, OpenGraph data |

## Element Types

| Variant                           | Fields                   | Example               |
| --------------------------------- | ------------------------ | --------------------- |
| `Text(String)`                    | Text content             | Paragraph text        |
| `Heading { level, text }`         | `u8`, `String`           | `<h1>` through `<h6>` |
| `Link { text, url }`              | `String`, `String`       | Hyperlinks            |
| `AgentLink { text, target, rel, capabilities }` | `String`, `String`, `String`, `Vec<String>` | Link to a `spine://` name |
| `Button { text, action_id }`      | `String`, `String`       | Interactive buttons   |
| `Input { label, input_type, id }` | `String` × 3             | Form inputs           |
| `Image { alt, src }`              | `String`, `String`       | Images                |
| `List { items, ordered }`         | `Vec<Element>`, `bool`   | Lists                 |
| `Container { tag, children }`     | `String`, `Vec<Element>` | Nested containers     |

## Raw HTML

```rust
let html = client.get_raw_html().await?;
```

Both `get_ur` and `get_raw_html` need a loaded page. Without a prior
`navigate` the daemon answers `no_page_loaded`; see
[Connecting](./connecting.md#errors) for how to read the code.

## Labelled content

Content from the network is data, not instructions. Each of these methods has
a `_labelled` form that returns the content with a label saying where it came
from and what this client checked. The plain methods are unchanged.

```rust
// A page: unsigned third-party content from the URL passed to `navigate`.
client.navigate("https://example.com/").await?;
let page = client.get_raw_html_labelled().await?;
println!("{}", page.provenance());
// UNSIGNED third-party content from https://example.com/, 1,234 bytes, ~309 tokens

// Its parsed form: derived from the page, by spine.html/parse.
let ur = client.get_ur_labelled().await?;

// A named resource: signed, and verified by this client against the record.
let doc = client.fetch_resource_labelled("spine://did:.../doc").await?;
assert!(doc.provenance().is_signed());

// For a model: the content in a data fence, label on the opening line.
if let Ok(text) = doc.into_text() {
    prompt.push_str(&text.fenced());
}
```

`get_raw_html_labelled` and `get_ur_labelled` need the URL, which the client
records from its own successful `navigate`; on a connection that has not
navigated they return an error. The label is computed by the client and is not
carried on the wire or signed in its own right, so it is not evidence for a
third party. `approx_tokens` is `ceil(bytes / 4)` for text and independent of
any model's tokenizer: use it to size things, never for billing or limits. The
fence is a convention that marks data; it does not stop a model following
instructions written inside it. See `docs/spec/04-objects.md`, "Content
provenance label (client-computed)".

## Fetch at a budget

```rust
use spine_agent::{FetchBudget, ResourceError};

let budget = FetchBudget { max_bytes: Some(64 * 1024), max_tokens: Some(8_000) };
match client.fetch_resource_within("spine://did:.../doc", budget).await {
    Ok(doc) => { /* the whole verified object, with its label */ }
    Err(e) => match e.downcast_ref::<ResourceError>() {
        Some(ResourceError::OverBudget { bytes, budget_bytes, .. }) => { /* too big */ }
        _ => { /* any other failure */ }
    },
}
```

`read_resource_within` and the `_with` and `_with_log` forms take the same
budget. `max_tokens` applies to text only (`ceil(bytes / 4)`, so it is a byte
bound of four times the tokens) and is ignored for other content. A budgeted
fetch never truncates: it returns the whole verified object, labelled, or an
error, because a prefix cannot be verified against the resource id. The signed
record declares no size, so the bound is checked against the total the origin
claims in its first chunk, and again against the bytes received. See
`docs/spec/04-objects.md`, "Fetch at a budget".
