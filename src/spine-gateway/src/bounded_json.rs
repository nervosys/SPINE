//! `BoundedJson`: a JSON request extractor that refuses a body of too many
//! small items before decoding it.
//!
//! A body is bounded in bytes by `DefaultBodyLimit`, but a JSON body of small
//! items decodes into far more memory than its length: a `serde_json::Value`
//! is about 32 bytes for a two-byte `0,`, so one 8 MiB body is roughly 130 MiB
//! decoded and a 40 MiB one roughly 600 MiB. The figures are estimated from
//! type sizes, not measured. `BoundedJson` counts the items with
//! [`json_items_within`] (no allocation) and answers `413` over the bound.

use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Json;
use serde::de::DeserializeOwned;
use spine_protocol::json_bound::json_items_within;
use spine_protocol::resource::MAX_RESOURCE_BYTES;

use crate::{err, ErrorResponse};

/// Most JSON values and object keys a request body may hold on a route with
/// the 8 MiB body limit. The mesh bounds its envelopes at the same figure.
pub(crate) const MAX_JSON_BODY_ITEMS: usize = 262_144;

/// Most JSON values and object keys the `/v1/resources` upload body may hold.
///
/// The body's `data` is a `Vec<u8>` written as a JSON array of numbers, one
/// item per byte, and a resource may be up to `MAX_RESOURCE_BYTES`. This
/// route therefore still decodes a large body. A `Vec<u8>` is one byte per
/// item, so the expansion there is small; the `record: Value` beside it is
/// what the 65,536 items of slack cover.
pub(crate) const MAX_RESOURCE_UPLOAD_ITEMS: usize = MAX_RESOURCE_BYTES + 65_536;

/// The rejection of [`BoundedJson`]: a status and the crate's JSON error body.
pub(crate) type BoundedJsonRejection = (StatusCode, Json<ErrorResponse>);

/// [`BoundedJson`] for `/v1/resources`; see [`MAX_RESOURCE_UPLOAD_ITEMS`].
pub(crate) type ResourceJson<T> = BoundedJson<T, MAX_RESOURCE_UPLOAD_ITEMS>;

/// Like `axum::Json<T>` for a request body, but a body holding more than
/// `MAX` JSON items is refused with `413` before it is decoded.
///
/// Rejections: `415` for a content type that is not `application/json` or a
/// `+json` type; the body extractor's own status when the body cannot be read
/// (`413` over the route's `DefaultBodyLimit`); `413` over `MAX` items; `400`
/// for malformed JSON; `422` for well-formed JSON that is not a `T`.
pub(crate) struct BoundedJson<T, const MAX: usize = MAX_JSON_BODY_ITEMS>(pub T);

impl<T, S, const MAX: usize> FromRequest<S> for BoundedJson<T, MAX>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = BoundedJsonRejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        if !is_json_content_type(req.headers()) {
            return Err(err(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected request with `Content-Type: application/json`",
            ));
        }
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|rejection| err(rejection.status(), rejection.body_text()))?;
        decode_bounded(&bytes, MAX).map(BoundedJson)
    }
}

/// Whether the content type is `application/json` or an `application/*+json`
/// type, parameters ignored, as `axum::Json` checks it.
fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(value) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let essence = value.split(';').next().unwrap_or("").trim();
    let Some((kind, subtype)) = essence.split_once('/') else {
        return false;
    };
    kind.eq_ignore_ascii_case("application")
        && (subtype.eq_ignore_ascii_case("json")
            || subtype
                .rsplit_once('+')
                .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("json")))
}

/// Check the item bound, then decode. Malformed JSON is `400`, well-formed
/// JSON of the wrong shape `422`, as `axum::Json` distinguishes them.
fn decode_bounded<T: DeserializeOwned>(
    bytes: &[u8],
    max: usize,
) -> Result<T, BoundedJsonRejection> {
    if !json_items_within(bytes, max) {
        return Err(err(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("request body holds more than {max} JSON items"),
        ));
    }
    serde_json::from_slice(bytes).map_err(|e| match e.classify() {
        serde_json::error::Category::Data => err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "request body does not match the expected shape",
        ),
        _ => err(StatusCode::BAD_REQUEST, "request body is not valid JSON"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(content_type: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_str(content_type).unwrap(),
        );
        h
    }

    #[test]
    fn content_type_is_json_or_a_json_suffix() {
        assert!(is_json_content_type(&headers("application/json")));
        assert!(is_json_content_type(&headers(
            "application/json; charset=utf-8"
        )));
        assert!(is_json_content_type(&headers("Application/JSON")));
        assert!(is_json_content_type(&headers("application/vnd.api+json")));
        assert!(!is_json_content_type(&headers("text/plain")));
        assert!(!is_json_content_type(&headers("text/json")));
        assert!(!is_json_content_type(&headers("application/jsonx")));
        assert!(!is_json_content_type(&headers("application/json+x")));
        assert!(!is_json_content_type(&HeaderMap::new()));
    }

    #[test]
    fn decode_bounded_maps_each_failure_to_its_status() {
        let ok: Vec<u8> = decode_bounded(b"[1,2,3]", 4).unwrap();
        assert_eq!(ok, vec![1, 2, 3]);
        assert_eq!(
            decode_bounded::<Vec<u8>>(b"[1,2,3]", 3).unwrap_err().0,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            decode_bounded::<Vec<u8>>(b"[1,2", 10).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            decode_bounded::<Vec<u8>>(br#"{"a":1}"#, 10).unwrap_err().0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
}
