// Allow dead code for human interaction simulation APIs
#![allow(dead_code)]

use anyhow::Result;
use rand::prelude::*;
use serde::{Deserialize, Serialize};
use spine_compiler::Compiler;
use spine_protocol::SpineBinary;
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone, Default)]
struct SemanticInfo {
    title: String,
    page_type: PageType,
    inferred_state: HashMap<String, String>,
    intent: String,
    reasoning: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
enum PageType {
    #[default]
    Unknown,
    Content,
    Interactive,
    Navigation,
}

/// Simulates human-like interaction patterns for agentic browsing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanInteractionEngine {
    pub jitter_factor: f32,
    pub typing_speed_wpm: u32,
    pub reaction_time_ms: u64,
}

impl Default for HumanInteractionEngine {
    fn default() -> Self {
        Self {
            jitter_factor: 0.1,
            typing_speed_wpm: 60,
            reaction_time_ms: 250,
        }
    }
}

impl HumanInteractionEngine {
    pub fn new(jitter: f32, wpm: u32, reaction: u64) -> Self {
        Self {
            jitter_factor: jitter,
            typing_speed_wpm: wpm,
            reaction_time_ms: reaction,
        }
    }

    /// Generates a realistic mouse path between two points.
    pub fn generate_mouse_path(
        &self,
        start: (f32, f32),
        end: (f32, f32),
        steps: usize,
    ) -> Vec<(f32, f32)> {
        let mut path = Vec::with_capacity(steps);
        let mut rng = thread_rng();

        for i in 0..=steps {
            let t = i as f32 / steps as f32;

            // Linear interpolation
            let mut x = start.0 + (end.0 - start.0) * t;
            let mut y = start.1 + (end.1 - start.1) * t;

            // Add jitter (Bezier-like curve simulation)
            if i > 0 && i < steps {
                let jitter_x =
                    (rng.gen::<f32>() - 0.5) * (end.0 - start.0).abs() * self.jitter_factor;
                let jitter_y =
                    (rng.gen::<f32>() - 0.5) * (end.1 - start.1).abs() * self.jitter_factor;
                x += jitter_x;
                y += jitter_y;
            }

            path.push((x, y));
        }

        path
    }

    /// Generates delays between keystrokes for a given string.
    pub fn generate_typing_delays(&self, text: &str) -> Vec<Duration> {
        let mut delays = Vec::with_capacity(text.len());
        let mut rng = thread_rng();

        // Average ms per character based on WPM (assuming 5 chars per word)
        let avg_ms = 60000 / (self.typing_speed_wpm * 5);

        for c in text.chars() {
            let mut delay = avg_ms as f32;

            // Add randomness
            delay *= rng.gen_range(0.5..1.5);

            // Longer delay for spaces and punctuation
            if c.is_whitespace() || c.is_ascii_punctuation() {
                delay *= 1.5;
            }

            delays.push(Duration::from_millis(delay as u64));
        }

        delays
    }

    /// Simulates a human click with variable duration.
    pub fn simulate_click_duration(&self) -> Duration {
        let mut rng = thread_rng();
        // Typical human click is 50ms to 150ms
        Duration::from_millis(rng.gen_range(50..150))
    }
}

/// Deepest DOM nesting `HumanTranspiler::transpile` will convert, counted
/// like the generated source is indented: the two wrapper levels (`fn render`
/// and `element Root`) count, so a body child is at level 2.
///
/// This only bounds the recursion in `convert_node` (a page can nest hundreds
/// of thousands of elements; each level is a stack frame, and an overflow
/// aborts the process) and the quadratic indentation it writes. It is
/// deliberately far above `spine_compiler::MAX_PARSE_NESTING` (16): a page
/// nested deeper than the compiler's own limit fails in
/// `Compiler::compile` anyway, so nothing between 17 and this limit would
/// ever compile.
pub const MAX_TRANSPILE_DEPTH: usize = 64;

/// Make `s` safe to put after `//` in generated HLS.
///
/// `parse_comment` takes everything up to the next `\n`, so a newline in page
/// data would end the comment and the rest would be parsed as statements.
/// Every control character (`char::is_control`, which includes `\n`, `\r`
/// and `\t`) is replaced with a space. Nothing else can end a comment.
fn sanitize_comment(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Make `s` safe to write bare where HLS expects an identifier (state names,
/// tag names after `map_tag`, attribute names, event names).
///
/// `parse_identifier` is `take_while1(|c| c.is_alphanumeric() || c == '_')`,
/// so exactly those characters are kept (Unicode alphanumerics included) and
/// every other character becomes `_`. Every identifier character may also
/// start an identifier (a digit is fine), so no prefix is needed. Returns
/// `None` if `s` is empty, in which case the caller skips the item.
fn sanitize_identifier(s: &str) -> Option<String> {
    if s.is_empty() {
        return None;
    }
    Some(
        s.chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect(),
    )
}

/// Make `s` safe to put between double quotes in generated HLS.
///
/// `parse_string_lit` is `"` then `take_while(|c| c != '"')` then `"`: there
/// is no escape syntax, so a backslash-quote still ends the string. Every `"`
/// is therefore replaced with `'`, and every control character (including
/// newlines) with a space. All other characters are accepted inside a string.
/// An empty result is a valid literal (`""`); text nodes still skip it
/// because an empty text node carries nothing.
fn sanitize_string(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '"' => '\'',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

/// Fail once the generated source is past what the compiler accepts, so a
/// large page is refused while it is being built and not after.
fn check_source_size(hls: &str) -> Result<()> {
    if hls.len() > spine_compiler::MAX_SOURCE_BYTES {
        anyhow::bail!(
            "page too large to transpile: generated source exceeds {} bytes",
            spine_compiler::MAX_SOURCE_BYTES
        );
    }
    Ok(())
}

pub struct HumanTranspiler;

impl HumanTranspiler {
    pub fn transpile(html: &str, css: &str, js: &str) -> Result<SpineBinary> {
        // Bounded in time: a deeply nested page costs the tree builder time
        // quadratic in its depth.
        let document = spine_parser::parse_document_bounded(html)?;
        let mut hls_source = String::new();

        // 1. Semantic Analysis Pass
        let semantic_info = Self::analyze_semantics(&document);
        hls_source.push_str(&format!(
            "// Semantic Analysis: {}\n",
            sanitize_comment(&semantic_info.title)
        ));
        check_source_size(&hls_source)?;
        hls_source.push_str(&format!("// Page Type: {:?}\n", semantic_info.page_type));
        hls_source.push_str(&format!(
            "// Inferred Intent: {}\n",
            sanitize_comment(&semantic_info.intent)
        ));
        for reason in &semantic_info.reasoning {
            hls_source.push_str(&format!("// Reasoning: {}\n", sanitize_comment(reason)));
        }

        // 2. State Generation. Names were made identifiers when they were
        // collected; sorted so the output does not depend on hash order.
        let mut states: Vec<(String, String)> = semantic_info.inferred_state.into_iter().collect();
        states.sort();
        for (name, initial) in states {
            hls_source.push_str(&format!("state {} = {}\n", name, initial));
            check_source_size(&hls_source)?;
        }

        // 3. Capability Requirements
        hls_source.push_str("capability network\n");
        hls_source.push_str("capability storage\n\n");

        // Extract global styles from <style> tags
        let style_selector = scraper::Selector::parse("style")
            .map_err(|_| anyhow::anyhow!("Invalid CSS selector: style"))?;
        let mut global_css = css.to_string();
        for style_node in document.select(&style_selector) {
            global_css.push_str(&style_node.text().collect::<String>());
        }

        // Extract global scripts from <script> tags
        let script_selector = scraper::Selector::parse("script")
            .map_err(|_| anyhow::anyhow!("Invalid CSS selector: script"))?;
        let mut global_js = js.to_string();
        for script_node in document.select(&script_selector) {
            global_js.push_str(&script_node.text().collect::<String>());
        }

        if !global_css.is_empty() {
            hls_source.push_str(&format!("// Global CSS: {} bytes\n", global_css.len()));
        }
        if !global_js.is_empty() {
            hls_source.push_str(&format!("// Global JS: {} bytes\n", global_js.len()));
        }

        hls_source.push_str("fn render() {\n");
        hls_source.push_str("  element Root {\n");

        // Traverse the body
        let body_selector = scraper::Selector::parse("body")
            .map_err(|_| anyhow::anyhow!("Invalid CSS selector: body"))?;
        if let Some(body) = document.select(&body_selector).next() {
            for child in body.children() {
                Self::convert_node(child, &mut hls_source, 2)?;
            }
        } else {
            // Fallback to root children if no body
            for child in document.tree.root().children() {
                Self::convert_node(child, &mut hls_source, 2)?;
            }
        }

        hls_source.push_str("  }\n");
        hls_source.push_str("}\n");
        check_source_size(&hls_source)?;

        // Compile the generated HLS to HLB
        Compiler::compile(&hls_source)
    }

    fn analyze_semantics(doc: &scraper::Html) -> SemanticInfo {
        let mut info = SemanticInfo::default();

        // Title extraction
        let Ok(title_selector) = scraper::Selector::parse("title") else {
            return info;
        };
        if let Some(title) = doc.select(&title_selector).next() {
            info.title = title.text().collect();
        }

        // Page type inference
        let Ok(form_selector) = scraper::Selector::parse("form") else {
            return info;
        };
        let Ok(article_selector) = scraper::Selector::parse("article") else {
            return info;
        };
        let Ok(search_selector) =
            scraper::Selector::parse("input[type='search'], input[name='q'], input[name='query']")
        else {
            return info;
        };
        let Ok(login_selector) = scraper::Selector::parse("input[type='password']") else {
            return info;
        };

        if doc.select(&form_selector).next().is_some() {
            info.page_type = PageType::Interactive;
            info.reasoning
                .push("Found form elements, suggesting interactivity.".to_string());
        } else if doc.select(&article_selector).next().is_some() {
            info.page_type = PageType::Content;
            info.reasoning
                .push("Found article tags, suggesting content-heavy page.".to_string());
        }

        // Intent inference
        if doc.select(&search_selector).next().is_some() {
            info.intent = "Search".to_string();
            info.reasoning
                .push("Detected search input field.".to_string());
        } else if doc.select(&login_selector).next().is_some() {
            info.intent = "Authentication".to_string();
            info.reasoning
                .push("Detected password input field.".to_string());
        } else if info.page_type == PageType::Content {
            info.intent = "Information Retrieval".to_string();
        } else {
            info.intent = "Exploration".to_string();
        }

        // Inferred state from inputs
        let Ok(input_selector) = scraper::Selector::parse("input[name]") else {
            return info;
        };
        for input in doc.select(&input_selector) {
            if let Some(name) = input.value().attr("name") {
                // Keyed by the sanitised name, so two names that sanitise to
                // the same identifier give one `state` line.
                if let Some(safe_name) = sanitize_identifier(name) {
                    info.inferred_state.insert(safe_name, "\"\"".to_string());
                }
            }
        }

        info
    }

    /// Convert one DOM node (and its subtree) to HLS source.
    ///
    /// `indent` is the nesting level (see [`MAX_TRANSPILE_DEPTH`]). Returns
    /// `Err` instead of recursing past that depth, and as soon as `hls` is
    /// past `spine_compiler::MAX_SOURCE_BYTES`.
    fn convert_node(
        node: ego_tree::NodeRef<scraper::node::Node>,
        hls: &mut String,
        indent: usize,
    ) -> Result<()> {
        use scraper::node::Node;

        if indent > MAX_TRANSPILE_DEPTH {
            anyhow::bail!(
                "page nesting too deep to transpile (limit {} levels)",
                MAX_TRANSPILE_DEPTH
            );
        }
        check_source_size(hls)?;

        let indent_str = "  ".repeat(indent);

        match node.value() {
            Node::Element(elem) => {
                let tag = elem.name();

                // Skip script and style tags as they are handled separately or ignored
                if tag == "script" || tag == "style" {
                    return Ok(());
                }

                let Some(hls_tag) = sanitize_identifier(&Self::map_tag(tag)) else {
                    return Ok(());
                };
                hls.push_str(&format!("{}element {} {{\n", indent_str, hls_tag));

                // Attributes
                for (name, value) in elem.attrs() {
                    if name == "style" {
                        // Parse inline CSS
                        Self::convert_css(value, hls, indent + 1);
                    } else if name.starts_with("on") {
                        // Event handler attributes (`onclick`, ...) are dropped
                        // on purpose. They were written as `on_NAME -> emit(..)`
                        // lines carrying the page's JavaScript text, which the
                        // grammar has no syntax for (events are not parsed), so
                        // they only broke the program. The page's script is
                        // never part of the generated program.
                    } else if let Some(attr_name) = sanitize_identifier(name) {
                        hls.push_str(&format!(
                            "{}  attribute {} \"{}\"\n",
                            indent_str,
                            attr_name,
                            sanitize_string(value)
                        ));
                    }
                    check_source_size(hls)?;
                }

                // Children
                for child in node.children() {
                    Self::convert_node(child, hls, indent + 1)?;
                }

                hls.push_str(&format!("{}}}\n", indent_str));
            }
            Node::Text(text) => {
                let content = sanitize_string(text.trim());
                if !content.is_empty() {
                    hls.push_str(&format!("{}text \"{}\"\n", indent_str, content));
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn map_tag(tag: &str) -> String {
        match tag {
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => "Heading".to_string(),
            "a" => "Link".to_string(),
            "button" => "Button".to_string(),
            "img" => "Image".to_string(),
            "ul" | "ol" => "List".to_string(),
            "li" => "ListItem".to_string(),
            "input" => "Input".to_string(),
            "label" => "Label".to_string(),
            "form" => "Form".to_string(),
            "table" => "Table".to_string(),
            "tr" => "Row".to_string(),
            "td" | "th" => "Cell".to_string(),
            "nav" => "Navigation".to_string(),
            "footer" => "Footer".to_string(),
            "header" => "Header".to_string(),
            "main" => "MainContent".to_string(),
            "section" => "Section".to_string(),
            "article" => "Article".to_string(),
            "aside" => "Aside".to_string(),
            _ => {
                // Default: capitalize first letter
                let mut chars = tag.chars();
                match chars.next() {
                    None => "Element".to_string(),
                    Some(f) => f.to_uppercase().collect::<String>() + chars.as_str(),
                }
            }
        }
    }

    fn convert_css(style: &str, hls: &mut String, indent: usize) {
        let indent_str = "  ".repeat(indent);
        for declaration in style.split(';') {
            let parts: Vec<&str> = declaration.split(':').collect();
            if parts.len() == 2 {
                let Some(key) = sanitize_identifier(parts[0].trim()) else {
                    continue;
                };
                let value = parts[1].trim();
                hls.push_str(&format!(
                    "{}attribute {} \"{}\"\n",
                    indent_str,
                    key,
                    sanitize_string(value)
                ));
            }
        }
    }
}

/// Reasoning Engine: Analyzes the Unified Representation to suggest agentic actions.
pub struct ReasoningEngine;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentAction {
    pub action_type: String,
    pub target_id: Option<String>,
    pub payload: Option<serde_json::Value>,
    pub confidence: f32,
    pub reasoning: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPlan {
    pub goal: String,
    pub steps: Vec<AgentAction>,
    pub estimated_success: f32,
}

impl Default for ReasoningEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ReasoningEngine {
    pub fn new() -> Self {
        Self
    }

    pub fn suggest_actions(&self, ur: &spine_parser::UnifiedRepresentation) -> Vec<AgentAction> {
        let mut suggestions = Vec::new();
        use spine_parser::Element;

        for node in &ur.elements {
            match node {
                Element::Button { text, action_id }
                | Element::Link {
                    text,
                    url: action_id,
                } => {
                    let text_low = text.to_lowercase();
                    if text_low.contains("search") || text_low.contains("find") {
                        suggestions.push(AgentAction {
                            action_type: "Search".to_string(),
                            target_id: Some(action_id.clone()),
                            payload: None,
                            confidence: 0.85,
                            reasoning: format!("Found search-related element with text '{}'", text),
                        });
                    } else if text_low.contains("login") || text_low.contains("sign in") {
                        suggestions.push(AgentAction {
                            action_type: "Authenticate".to_string(),
                            target_id: Some(action_id.clone()),
                            payload: None,
                            confidence: 0.9,
                            reasoning: "Detected authentication entry point.".to_string(),
                        });
                    }
                }
                Element::Input {
                    label,
                    input_type,
                    id,
                } => {
                    let label_low = label.to_lowercase();
                    if label_low.contains("search")
                        || input_type == "search"
                        || id.contains("search")
                    {
                        suggestions.push(AgentAction {
                            action_type: "InputSearch".to_string(),
                            target_id: Some(id.clone()),
                            payload: Some(serde_json::json!({ "label": label })),
                            confidence: 0.95,
                            reasoning: "Identified primary search input field.".to_string(),
                        });
                    }
                }
                _ => {}
            }
        }

        // Sort by confidence
        suggestions.sort_by(|a, b| {
            b.confidence
                .partial_cmp(&a.confidence)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        suggestions
    }

    pub fn create_plan(&self, goal: &str, ur: &spine_parser::UnifiedRepresentation) -> AgentPlan {
        let suggestions = self.suggest_actions(ur);
        let mut steps = Vec::new();
        let mut confidence_sum = 0.0;

        // Heuristic: If goal contains "search", prioritize search actions
        if goal.to_lowercase().contains("search") {
            if let Some(search_input) = suggestions.iter().find(|a| a.action_type == "InputSearch")
            {
                steps.push(search_input.clone());
                confidence_sum += search_input.confidence;
            }
            if let Some(search_btn) = suggestions.iter().find(|a| a.action_type == "Search") {
                steps.push(search_btn.clone());
                confidence_sum += search_btn.confidence;
            }
        } else if goal.to_lowercase().contains("login") || goal.to_lowercase().contains("auth") {
            if let Some(auth_btn) = suggestions.iter().find(|a| a.action_type == "Authenticate") {
                steps.push(auth_btn.clone());
                confidence_sum += auth_btn.confidence;
            }
        }

        let estimated_success = if steps.is_empty() {
            0.0
        } else {
            confidence_sum / steps.len() as f32
        };

        AgentPlan {
            goal: goal.to_string(),
            steps,
            estimated_success,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spine_protocol::Instruction;

    #[test]
    fn test_transpile_simple() {
        let html = "<div><h1>Hello</h1><button>Click</button></div>";
        let result = HumanTranspiler::transpile(html, "", "");
        assert!(result.is_ok());
        let bin = result.unwrap();
        assert!(!bin.instructions.is_empty());
    }

    fn caps(bin: &SpineBinary) -> Vec<&str> {
        bin.capabilities.iter().map(|s| s.as_str()).collect()
    }

    #[test]
    fn test_deep_nesting_is_refused_without_overflow() {
        let html = "<div>".repeat(2_000);
        let result = HumanTranspiler::transpile(&html, "", "");
        let err = result.expect_err("100,000 levels must be refused");
        assert!(err.to_string().contains("nesting"), "{err}");
    }

    #[test]
    fn test_nesting_over_compiler_limit_still_errs() {
        // Over MAX_PARSE_NESTING but under MAX_TRANSPILE_DEPTH: the compiler
        // refuses it.
        let html = format!("{}x{}", "<div>".repeat(30), "</div>".repeat(30));
        assert!(HumanTranspiler::transpile(&html, "", "").is_err());
    }

    #[test]
    fn test_huge_flat_page_is_refused() {
        let html = format!("<body>{}</body>", "<p>x</p>".repeat(40_000));
        assert!(HumanTranspiler::transpile(&html, "", "").is_err());
    }

    #[test]
    fn test_title_newline_cannot_add_capability() {
        let html =
            "<html><head><title>x\ncapability evil</title></head><body><p>hi</p></body></html>";
        let bin = HumanTranspiler::transpile(html, "", "").unwrap();
        let caps = caps(&bin);
        assert!(!caps.contains(&"evil"), "{caps:?}");
        assert!(caps.contains(&"network"), "{caps:?}");
    }

    #[test]
    fn test_input_name_cannot_add_capability() {
        let html = "<body><input name='a=\"1\"\ncapability\nevil\nb'></body>";
        let bin = HumanTranspiler::transpile(html, "", "").unwrap();
        assert!(!caps(&bin).contains(&"evil"), "{:?}", caps(&bin));
    }

    #[test]
    fn test_text_node_cannot_add_capability() {
        let html = "<body><p>\" }\n}\ncapability evil</p></body>";
        let bin = HumanTranspiler::transpile(html, "", "").unwrap();
        let caps = caps(&bin);
        assert!(!caps.contains(&"evil"), "{caps:?}");
        assert!(caps.contains(&"network"), "{caps:?}");
    }

    fn tags(bin: &SpineBinary) -> Vec<&str> {
        bin.instructions
            .iter()
            .filter_map(|i| match i {
                Instruction::DefineElement { tag, .. } => Some(tag.as_str()),
                _ => None,
            })
            .collect()
    }

    fn attribute_keys(bin: &SpineBinary) -> Vec<&str> {
        bin.instructions
            .iter()
            .filter_map(|i| match i {
                Instruction::SetAttributeFromStack { key, .. } => Some(key.as_str()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn test_page_compiles_with_attributes_state_and_no_handlers() {
        let html = r#"<body><a href="https://example.org/" class="x">Hi</a><form><input type="text" name="q"><button onclick="evil()">Go</button></form></body>"#;
        let bin = HumanTranspiler::transpile(html, "", "").unwrap();

        let tags = tags(&bin);
        for expected in ["Link", "Form", "Input", "Button"] {
            assert!(tags.contains(&expected), "{expected} missing from {tags:?}");
        }

        // `href` is set from a pushed string.
        assert!(bin.instructions.windows(2).any(|w| matches!(
            (&w[0], &w[1]),
            (Instruction::Push(v), Instruction::SetAttributeFromStack { key, .. })
                if key == "href" && v.as_str() == Some("https://example.org/")
        )));

        // The `state q = ""` line parsed, so the capabilities after it did too.
        assert!(bin
            .instructions
            .contains(&Instruction::DeclareStateFromStack {
                name: "q".to_string()
            }));
        assert!(caps(&bin).contains(&"network"), "{:?}", caps(&bin));

        // The `onclick` handler, and its script, are not in the program.
        assert!(!format!("{bin:?}").contains("evil"));
        assert!(!attribute_keys(&bin).contains(&"onclick"));
    }

    #[test]
    fn test_inline_css_becomes_attributes_even_when_empty() {
        let html = r#"<body><p style="color: red; margin:">x</p></body>"#;
        let bin = HumanTranspiler::transpile(html, "", "").unwrap();
        let keys = attribute_keys(&bin);
        assert!(keys.contains(&"color"), "{keys:?}");
        assert!(keys.contains(&"margin"), "{keys:?}");
    }

    #[test]
    fn test_attribute_payloads_cannot_add_capability() {
        // Quotes and newlines in attribute values, inline CSS and attribute
        // names must stay inside their string or identifier.
        let html = "<body><p title='a\"\ncapability evil' style='color:red\"\ncapability evil' x\"y='1\"\n}\ncapability evil'>t</p></body>";
        let bin = HumanTranspiler::transpile(html, "", "").unwrap();
        let caps = caps(&bin);
        assert!(!caps.contains(&"evil"), "{caps:?}");
        assert!(caps.contains(&"network"), "{caps:?}");
        assert!(caps.contains(&"storage"), "{caps:?}");
        // Nothing but the program's own elements.
        assert_eq!(tags(&bin), vec!["Root", "P"]);
    }

    #[test]
    fn test_sanitize_comment() {
        assert_eq!(sanitize_comment("a\nb\rc\td"), "a b c d");
        assert_eq!(sanitize_comment("plain // text"), "plain // text");
    }

    #[test]
    fn test_sanitize_identifier() {
        assert_eq!(
            sanitize_identifier("user-name"),
            Some("user_name".to_string())
        );
        assert_eq!(
            sanitize_identifier("a b\n\"{}=c"),
            Some("a_b_____c".to_string())
        );
        assert_eq!(sanitize_identifier("9lives"), Some("9lives".to_string()));
        assert_eq!(
            sanitize_identifier("caf\u{e9}_1"),
            Some("caf\u{e9}_1".to_string())
        );
        assert_eq!(sanitize_identifier(""), None);
    }

    #[test]
    fn test_sanitize_string() {
        let out = sanitize_string("a\"b\\\"c\nd\re\u{0}");
        assert!(!out.contains('"'));
        assert!(!out.chars().any(|c| c.is_control()));
        assert_eq!(out, "a'b\\'c d e ");
    }

    #[test]
    fn test_same_sanitised_name_gives_one_state() {
        let doc =
            scraper::Html::parse_document("<body><input name='a-b'><input name='a b'></body>");
        let info = HumanTranspiler::analyze_semantics(&doc);
        assert_eq!(info.inferred_state.len(), 1);
        assert!(info.inferred_state.contains_key("a_b"));
    }

    #[test]
    fn test_human_interaction() {
        let engine = HumanInteractionEngine::default();

        let path = engine.generate_mouse_path((0.0, 0.0), (100.0, 100.0), 10);
        assert_eq!(path.len(), 11);
        assert_eq!(path[0], (0.0, 0.0));
        assert_eq!(path[10], (100.0, 100.0));

        let delays = engine.generate_typing_delays("Hello World");
        assert_eq!(delays.len(), 11);

        let click = engine.simulate_click_duration();
        assert!(click.as_millis() >= 50 && click.as_millis() <= 150);
    }

    #[test]
    fn test_engine_custom_params() {
        let engine = HumanInteractionEngine::new(0.5, 120, 500);
        assert_eq!(engine.jitter_factor, 0.5);
        assert_eq!(engine.typing_speed_wpm, 120);
        assert_eq!(engine.reaction_time_ms, 500);
    }

    #[test]
    fn test_mouse_path_single_step() {
        let engine = HumanInteractionEngine::default();
        let path = engine.generate_mouse_path((10.0, 20.0), (50.0, 60.0), 1);
        assert_eq!(path.len(), 2);
        assert_eq!(path[0], (10.0, 20.0));
        assert_eq!(path[1], (50.0, 60.0));
    }

    #[test]
    fn test_mouse_path_zero_jitter() {
        let engine = HumanInteractionEngine::new(0.0, 60, 250);
        let path = engine.generate_mouse_path((0.0, 0.0), (100.0, 0.0), 5);
        // With zero jitter, intermediate points are on the line
        for (i, &(x, y)) in path.iter().enumerate() {
            let expected_x = i as f32 * 20.0;
            assert!((x - expected_x).abs() < 0.01, "x={x} expected={expected_x}");
            assert!((y - 0.0).abs() < 0.01);
        }
    }

    #[test]
    fn test_typing_delays_empty_string() {
        let engine = HumanInteractionEngine::default();
        let delays = engine.generate_typing_delays("");
        assert!(delays.is_empty());
    }

    #[test]
    fn test_typing_delays_count_matches_chars() {
        let engine = HumanInteractionEngine::default();
        let text = "Hello, World! 123";
        let delays = engine.generate_typing_delays(text);
        assert_eq!(delays.len(), text.len());
    }

    #[test]
    fn test_engine_serde_roundtrip() {
        let engine = HumanInteractionEngine::new(0.2, 80, 300);
        let json = serde_json::to_string(&engine).unwrap();
        let restored: HumanInteractionEngine = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.jitter_factor, 0.2);
        assert_eq!(restored.typing_speed_wpm, 80);
        assert_eq!(restored.reaction_time_ms, 300);
    }

    #[test]
    fn test_map_tag_headings() {
        for tag in &["h1", "h2", "h3", "h4", "h5", "h6"] {
            assert_eq!(HumanTranspiler::map_tag(tag), "Heading");
        }
    }

    #[test]
    fn test_map_tag_semantic_elements() {
        assert_eq!(HumanTranspiler::map_tag("nav"), "Navigation");
        assert_eq!(HumanTranspiler::map_tag("footer"), "Footer");
        assert_eq!(HumanTranspiler::map_tag("header"), "Header");
        assert_eq!(HumanTranspiler::map_tag("main"), "MainContent");
        assert_eq!(HumanTranspiler::map_tag("article"), "Article");
        assert_eq!(HumanTranspiler::map_tag("section"), "Section");
    }

    #[test]
    fn test_map_tag_form_elements() {
        assert_eq!(HumanTranspiler::map_tag("form"), "Form");
        assert_eq!(HumanTranspiler::map_tag("input"), "Input");
        assert_eq!(HumanTranspiler::map_tag("button"), "Button");
        assert_eq!(HumanTranspiler::map_tag("label"), "Label");
    }

    #[test]
    fn test_map_tag_unknown_capitalizes() {
        assert_eq!(HumanTranspiler::map_tag("custom"), "Custom");
        assert_eq!(HumanTranspiler::map_tag("div"), "Div");
        assert_eq!(HumanTranspiler::map_tag("span"), "Span");
    }

    #[test]
    fn test_map_tag_empty() {
        assert_eq!(HumanTranspiler::map_tag(""), "Element");
    }

    #[test]
    fn test_transpile_with_css_and_js() {
        let html = "<body><h1>Test</h1></body>";
        let css = "body { color: red; }";
        let js = "console.log('hi');";
        let result = HumanTranspiler::transpile(html, css, js);
        assert!(result.is_ok());
    }

    #[test]
    fn test_transpile_with_form() {
        let html =
            r#"<body><form><input type="text" name="q"><button>Search</button></form></body>"#;
        let result = HumanTranspiler::transpile(html, "", "");
        assert!(result.is_ok());
    }

    #[test]
    fn test_reasoning_engine_search_actions() {
        let engine = ReasoningEngine::new();
        let ur = spine_parser::parse_html(
            r#"<body><input type="search" id="q" placeholder="Search"><button>Search</button></body>"#,
        ).unwrap();
        let actions = engine.suggest_actions(&ur);
        assert!(!actions.is_empty());
        // Should have InputSearch action
        assert!(actions.iter().any(|a| a.action_type == "InputSearch"));
        assert!(actions.iter().any(|a| a.action_type == "Search"));
        // Sorted by confidence descending
        for w in actions.windows(2) {
            assert!(w[0].confidence >= w[1].confidence);
        }
    }

    #[test]
    fn test_reasoning_engine_login_actions() {
        let engine = ReasoningEngine::new();
        let ur = spine_parser::parse_html(r#"<body><a href="/login">Sign In</a></body>"#).unwrap();
        let actions = engine.suggest_actions(&ur);
        assert!(actions.iter().any(|a| a.action_type == "Authenticate"));
    }

    #[test]
    fn test_reasoning_engine_no_actions() {
        let engine = ReasoningEngine::new();
        let ur = spine_parser::parse_html("<body><p>Plain text</p></body>").unwrap();
        let actions = engine.suggest_actions(&ur);
        assert!(actions.is_empty());
    }

    #[test]
    fn test_create_plan_search_goal() {
        let engine = ReasoningEngine::new();
        let ur = spine_parser::parse_html(
            r#"<body><input type="search" id="q" placeholder="Search"><button>Search</button></body>"#,
        ).unwrap();
        let plan = engine.create_plan("search for cats", &ur);
        assert_eq!(plan.goal, "search for cats");
        assert!(!plan.steps.is_empty());
        assert!(plan.estimated_success > 0.0);
    }

    #[test]
    fn test_create_plan_login_goal() {
        let engine = ReasoningEngine::new();
        let ur = spine_parser::parse_html(r#"<body><button>Login</button></body>"#).unwrap();
        let plan = engine.create_plan("login to site", &ur);
        assert!(!plan.steps.is_empty());
    }

    #[test]
    fn test_create_plan_empty_goal() {
        let engine = ReasoningEngine::new();
        let ur = spine_parser::parse_html("<body><p>Hello</p></body>").unwrap();
        let plan = engine.create_plan("browse around", &ur);
        assert_eq!(plan.estimated_success, 0.0);
        assert!(plan.steps.is_empty());
    }

    #[test]
    fn test_agent_action_serde() {
        let action = AgentAction {
            action_type: "Search".to_string(),
            target_id: Some("btn1".to_string()),
            payload: Some(serde_json::json!({"query": "test"})),
            confidence: 0.85,
            reasoning: "Found search button".to_string(),
        };
        let json = serde_json::to_string(&action).unwrap();
        let restored: AgentAction = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.action_type, "Search");
        assert_eq!(restored.confidence, 0.85);
    }

    #[test]
    fn test_agent_plan_serde() {
        let plan = AgentPlan {
            goal: "test".to_string(),
            steps: vec![],
            estimated_success: 0.5,
        };
        let json = serde_json::to_string(&plan).unwrap();
        let restored: AgentPlan = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.goal, "test");
    }
}
