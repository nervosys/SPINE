//! A cheap upper bound on how many values a JSON text decodes into.

/// Whether `bytes`, read as JSON, hold at most `max` values and object keys.
///
/// It counts `,`, `:`, `[` and `{` outside strings, plus one for the root.
/// Every value and key of a JSON text follows one of those or is the root, so
/// the count is never under the true number; an empty array or object counts
/// one more than it holds. It allocates nothing and does not validate: bytes
/// that are not JSON are refused by the decoder afterwards.
pub fn json_items_within(bytes: &[u8], max: usize) -> bool {
    let mut count = 1usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b',' | b':' | b'[' | b'{' => {
                count += 1;
                if count > max {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_item_scan_counts_outside_strings_only() {
        // Root, `[`, two commas: four. One element fewer than the count.
        assert!(json_items_within(b"[1,2,3]", 4));
        assert!(!json_items_within(b"[1,2,3]", 3));
        // An object: root, `{`, `:`, `,`, `:`.
        assert!(json_items_within(br#"{"a":1,"b":2}"#, 5));
        assert!(!json_items_within(br#"{"a":1,"b":2}"#, 4));
        // Structure inside a string is text, also after an escaped quote
        // and an escaped backslash.
        assert!(json_items_within(br#"",,,,[[[{{{:::""#, 1));
        assert!(json_items_within(br#""a\",,,,""#, 1));
        assert!(!json_items_within(br#"["a\\",1,2]"#, 3));
        assert!(json_items_within(br#"["a\\",1,2]"#, 4));
    }
}
