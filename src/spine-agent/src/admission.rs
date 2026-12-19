//! The publisher's half of capability admission (`docs/spec/02-names.md`,
//! section 11): make the proof-of-work stamp a node that asks for one wants, and
//! put it in the record before the record is signed.
//!
//! A node sets its own price (`namespace.capability_admission_bits`); a
//! publisher needs the largest price among the nodes it publishes to. The stamp
//! is bound to the publisher's key (the key in the record's `did:` name) and the
//! day, not to the record, so one stamp serves every record the key publishes
//! that day: [`with_admission_stamp`] keeps a stamp the record already carries
//! while it is current and strong enough, and mines only when it must.
//!
//! The stamp lives in the record's signed `meta`, so it has to be there when the
//! record is signed:
//!
//! ```no_run
//! # use spine_name::{NameRecord, SpineUri};
//! # fn demo(key: &spine_agent::SigningKey, now: u64) -> anyhow::Result<()> {
//! let record = NameRecord::new(SpineUri::did(key.verifying_key().to_bytes()), 1, now)?
//!     .with_capability("web.search");
//! let mut record = spine_agent::admission::with_admission_stamp(record, now, 16)?;
//! record.sign(key)?;
//! # Ok(()) }
//! ```
//!
//! Mining is blocking and memory-hungry (about 19 MiB per attempt, `2^bits`
//! attempts on average): from async code use [`mine_admission_stamp`], which
//! runs it on a blocking thread. How long an attempt takes on a given machine
//! was not measured when this was written.

use spine_name::admission::{ensure_stamp, AdmissionError};
use spine_name::NameRecord;

/// `record` carrying an admission stamp of at least `difficulty` leading zero
/// bits for its key and the epoch of `now_secs` (Unix seconds), ready to be
/// signed. Keeps the stamp the record already has when it is current and strong
/// enough; otherwise mines one, trying at most `2^(difficulty + 4)` nonces.
///
/// A record that advertises no capability, and a `difficulty` of 0, come back
/// unchanged: a node never asks for a stamp in either case. A `difficulty` above
/// [`spine_name::MAX_DIFFICULTY_BITS`] is an error. If the record is already
/// signed, sign it again after this: the stamp is part of the signed bytes.
pub fn with_admission_stamp(
    mut record: NameRecord,
    now_secs: u64,
    difficulty: u8,
) -> Result<NameRecord, AdmissionError> {
    ensure_stamp(&mut record, now_secs, difficulty)?;
    Ok(record)
}

/// [`with_admission_stamp`] on a blocking thread, for async callers.
pub async fn mine_admission_stamp(
    record: NameRecord,
    now_secs: u64,
    difficulty: u8,
) -> anyhow::Result<NameRecord> {
    tokio::task::spawn_blocking(move || with_admission_stamp(record, now_secs, difficulty))
        .await
        .map_err(|e| anyhow::anyhow!("stamp task failed: {e}"))?
        .map_err(anyhow::Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningKey;
    use spine_name::admission::{check_admission, AdmissionStamp, ADMISSION_META_KEY};
    use spine_name::SpineUri;

    const NOW: u64 = 1_700_000_000;

    fn record(capabilities: &[&str]) -> (SigningKey, NameRecord) {
        let key = SigningKey::from_bytes(&[5; 32]);
        let mut record =
            NameRecord::new(SpineUri::did(key.verifying_key().to_bytes()), 1, NOW).unwrap();
        for term in capabilities {
            record = record.with_capability(*term);
        }
        (key, record)
    }

    #[test]
    fn a_stamp_attached_before_signing_is_signed_and_admitted() {
        let (key, unsigned) = record(&["web.search"]);
        let mut stamped = with_admission_stamp(unsigned, NOW, 1).unwrap();
        assert!(stamped.meta.contains_key(ADMISSION_META_KEY));
        stamped.sign(&key).unwrap();
        stamped.verify().unwrap();
        check_admission(&stamped, NOW, 1).unwrap();
        // Stamping what is already stamped keeps the stamp: one evaluation to
        // check it, no mining.
        let before = AdmissionStamp::from_record(&stamped).unwrap();
        let again = with_admission_stamp(stamped, NOW + 60, 1).unwrap();
        assert_eq!(AdmissionStamp::from_record(&again).unwrap(), before);
    }

    #[test]
    fn nothing_is_stamped_when_nothing_would_be_asked() {
        let (_, plain) = record(&[]);
        let unchanged = with_admission_stamp(plain.clone(), NOW, 20).unwrap();
        assert_eq!(unchanged, plain);
        let (_, capable) = record(&["web.search"]);
        let unchanged = with_admission_stamp(capable.clone(), NOW, 0).unwrap();
        assert_eq!(unchanged, capable);
        assert!(matches!(
            with_admission_stamp(capable, NOW, spine_name::MAX_DIFFICULTY_BITS + 1),
            Err(AdmissionError::DifficultyTooHigh(_))
        ));
    }
}
