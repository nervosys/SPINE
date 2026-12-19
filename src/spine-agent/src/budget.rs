//! Fetch at a budget: a client-side bound on what one resource fetch may cost.
//!
//! Nothing here touches the wire. The record signs a resource id that commits
//! to the content type and the exact length (`spine_name::resource_id`), but it
//! does not state either, and no field of the record declares a size. The only
//! size the client sees before it has the bytes is `total_bytes` (and the
//! `content_type`) in the first `ResourceChunk`, which the serving node
//! chooses: it is a claim, checked only by the final verification against the
//! id. A budget is therefore enforced against that claim as soon as the first
//! chunk arrives, and again against the bytes actually received.
//!
//! There is no truncation. A prefix cannot be verified against the resource
//! id, and an unverified prefix must not carry a signed label, so a budgeted
//! fetch returns the whole verified object or an error.
use crate::provenance::estimate_tokens;
use std::fmt;

/// Bytes one estimated token stands for (`estimate_tokens` is
/// `ceil(bytes / 4)` for text).
pub const BYTES_PER_TOKEN: u64 = 4;

/// What a caller will pay for one resource, in bytes and in estimated tokens.
/// `None` is no bound on that axis.
///
/// `max_tokens` applies to text content types only (the types for which
/// [`estimate_tokens`] gives a count: `text/*`, JSON, XML). It is turned into a
/// byte bound of `max_tokens * 4` and enforced like `max_bytes`. For any other
/// content type `max_tokens` is ignored. The estimate is not any model's
/// tokenizer: use a byte bound for a hard limit.
///
/// A budget never truncates: the fetch returns the whole object, verified, or
/// [`ResourceError::OverBudget`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FetchBudget {
    /// Largest object, in bytes, the caller will accept.
    pub max_bytes: Option<u64>,
    /// Largest estimated token count the caller will accept, for text only.
    pub max_tokens: Option<u64>,
}

impl FetchBudget {
    /// A budget of `max_bytes` bytes.
    pub fn bytes(max_bytes: u64) -> Self {
        Self {
            max_bytes: Some(max_bytes),
            max_tokens: None,
        }
    }

    /// A budget of `max_tokens` estimated tokens, for text content.
    pub fn tokens(max_tokens: u64) -> Self {
        Self {
            max_bytes: None,
            max_tokens: Some(max_tokens),
        }
    }

    /// The byte bound this budget sets on content of `content_type`: the
    /// smaller of `max_bytes` and, for text, `max_tokens * 4` (saturating).
    /// `None` when nothing bounds that content.
    pub fn byte_bound(&self, content_type: &str) -> Option<u64> {
        let from_tokens = self
            .max_tokens
            .filter(|_| estimate_tokens(content_type, 0).is_some())
            .map(|tokens| tokens.saturating_mul(BYTES_PER_TOKEN));
        match (self.max_bytes, from_tokens) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The bound known before the content type is: `max_bytes` alone.
    pub(crate) fn byte_bound_untyped(&self) -> Option<u64> {
        self.max_bytes
    }

    /// Refuse `bytes` of `content_type` if it is over the budget. `declared`
    /// says `bytes` is the serving node's claimed total, not a count received.
    pub(crate) fn check(
        &self,
        content_type: &str,
        bytes: u64,
        declared: bool,
    ) -> Result<(), ResourceError> {
        match self.byte_bound(content_type) {
            Some(budget_bytes) if bytes > budget_bytes => Err(ResourceError::OverBudget {
                bytes,
                declared,
                budget_bytes,
            }),
            _ => Ok(()),
        }
    }
}

/// A typed refusal of a resource fetch by this client. It is carried inside the
/// `anyhow::Error` of the fetch and read back with `downcast_ref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceError {
    /// The object is larger than the [`FetchBudget`] allows. No label exists.
    OverBudget {
        /// The size that exceeded the budget: the node's declared total when
        /// `declared`, else the bytes received when the download was stopped.
        bytes: u64,
        /// True when `bytes` is the total the serving node declared in its
        /// first chunk (a claim, not signed), so nothing past that chunk was
        /// requested; false when it is a count of bytes actually received.
        declared: bool,
        /// The byte bound that applied to this content type.
        budget_bytes: u64,
    },
}

impl fmt::Display for ResourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OverBudget {
                bytes,
                declared,
                budget_bytes,
            } => write!(
                f,
                "resource is over budget: {} {bytes} bytes against a bound of {budget_bytes} bytes",
                if *declared { "declared" } else { "received" },
            ),
        }
    }
}

impl std::error::Error for ResourceError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_become_a_byte_bound_for_text_only() {
        let budget = FetchBudget::tokens(10);
        assert_eq!(budget.byte_bound("text/plain"), Some(40));
        assert_eq!(budget.byte_bound("application/json"), Some(40));
        assert_eq!(budget.byte_bound("image/png"), None);
        assert_eq!(budget.byte_bound("application/octet-stream"), None);
        assert_eq!(budget.byte_bound_untyped(), None);
    }

    #[test]
    fn the_smaller_bound_wins() {
        let both = FetchBudget {
            max_bytes: Some(100),
            max_tokens: Some(10),
        };
        assert_eq!(both.byte_bound("text/plain"), Some(40));
        assert_eq!(both.byte_bound("image/png"), Some(100));
        let wide = FetchBudget {
            max_bytes: Some(30),
            max_tokens: Some(10),
        };
        assert_eq!(wide.byte_bound("text/plain"), Some(30));
        assert_eq!(FetchBudget::default().byte_bound("text/plain"), None);
        assert_eq!(FetchBudget::bytes(7).byte_bound_untyped(), Some(7));
    }

    #[test]
    fn the_token_conversion_cannot_overflow() {
        let budget = FetchBudget::tokens(u64::MAX);
        assert_eq!(budget.byte_bound("text/plain"), Some(u64::MAX));
        assert!(budget.check("text/plain", u64::MAX, true).is_ok());
    }

    #[test]
    fn the_token_bound_agrees_with_the_estimate() {
        let budget = FetchBudget::tokens(3);
        for bytes in 0..=16u64 {
            let within = estimate_tokens("text/plain", bytes).unwrap() <= 3;
            assert_eq!(
                budget.check("text/plain", bytes, false).is_ok(),
                within,
                "{bytes} bytes"
            );
        }
    }

    #[test]
    fn over_budget_is_typed_and_says_what_was_counted() {
        let budget = FetchBudget::bytes(10);
        assert!(budget.check("image/png", 10, true).is_ok());
        assert_eq!(
            budget.check("image/png", 11, true),
            Err(ResourceError::OverBudget {
                bytes: 11,
                declared: true,
                budget_bytes: 10
            })
        );
        let error: anyhow::Error = budget.check("text/plain", 99, false).unwrap_err().into();
        assert!(matches!(
            error.downcast_ref::<ResourceError>(),
            Some(ResourceError::OverBudget {
                declared: false,
                ..
            })
        ));
        assert!(error.to_string().contains("over budget"));
    }

    #[test]
    fn a_token_budget_does_not_bound_other_content() {
        let budget = FetchBudget::tokens(1);
        assert!(budget.check("image/png", 1_000_000, true).is_ok());
        assert!(budget.check("text/plain", 5, true).is_err());
    }
}
