//! The record store and the persistent resolver under conflict, pressure and
//! restart (spec 02, sections 3 to 6): the ordering of records of one name is
//! total and arrival-order independent, a store at capacity gives up the record
//! furthest from home, expiry hides a record before any sweep removes it, a
//! tombstone outlives what it revokes for its own stated lifetime, and what a
//! publisher persisted survives a reopen with its sequence numbers intact.
//!
//! Time is always a parameter here: nothing sleeps.

use ed25519_dalek::SigningKey;
use spine_name::{
    Endpoint, NameKey, NameRecord, PutOutcome, RecordStore, SpineUri, MAX_RECORD_TTL_SECS,
};

const NOW: u64 = 10_000;

fn sk(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn name_of(seed: u8) -> SpineUri {
    SpineUri::did(sk(seed).verifying_key().to_bytes())
}

/// A signed record of the name derived from `seed`, distinguished by `endpoint`.
fn rec(seed: u8, seq: u64, at: u64, endpoint: &str) -> NameRecord {
    let key = sk(seed);
    let mut r = NameRecord::new(name_of(seed), seq, at)
        .unwrap()
        .with_endpoint(Endpoint::new("tcp", endpoint));
    r.sign(&key).unwrap();
    r
}

fn rec_ttl(seed: u8, seq: u64, at: u64, ttl: u32) -> NameRecord {
    let key = sk(seed);
    let mut r = NameRecord::new(name_of(seed), seq, at)
        .unwrap()
        .with_ttl(ttl)
        .with_endpoint(Endpoint::new("tcp", "h:1"));
    r.sign(&key).unwrap();
    r
}

fn tomb(seed: u8, seq: u64, at: u64) -> NameRecord {
    let key = sk(seed);
    let mut r = NameRecord::tombstone(name_of(seed), seq, at).unwrap();
    r.sign(&key).unwrap();
    r
}

/// Two fresh stores that are offered `a` and `b` in opposite orders.
fn both_orders(a: &NameRecord, b: &NameRecord) -> (RecordStore, RecordStore) {
    let mut ab = RecordStore::new();
    ab.put(a.clone(), NOW).unwrap();
    ab.put(b.clone(), NOW).unwrap();
    let mut ba = RecordStore::new();
    ba.put(b.clone(), NOW).unwrap();
    ba.put(a.clone(), NOW).unwrap();
    (ab, ba)
}

// ---- 1. conflicting sequences ------------------------------------------------

#[test]
fn equal_seq_with_different_publication_times_keeps_the_later_in_either_order() {
    let early = rec(1, 5, NOW - 100, "early:1");
    let late = rec(1, 5, NOW - 10, "late:1");
    let (ab, ba) = both_orders(&early, &late);
    let name = early.name.clone();
    assert_eq!(ab.get(&name), Some(&late));
    assert_eq!(ba.get(&name), Some(&late));
    assert_eq!(ab.len(), 1);
    assert_eq!(ba.len(), 1);
}

#[test]
fn equal_seq_and_time_with_different_content_converges_on_one_record() {
    let a = rec(1, 5, NOW - 10, "a:1");
    let b = rec(1, 5, NOW - 10, "b:1");
    assert_ne!(
        a, b,
        "the two records must be distinct for this to mean anything"
    );
    assert_ne!(a.signature, b.signature);

    let (ab, ba) = both_orders(&a, &b);
    let name = a.name.clone();
    // The documented tie-break is the greater signature (record.rs, supersedes).
    let winner = if a.signature > b.signature { &a } else { &b };
    assert_eq!(ab.get(&name), Some(winner));
    assert_eq!(ba.get(&name), Some(winner));
}

#[test]
fn the_held_winner_is_not_replaced_by_itself_or_by_the_loser() {
    let a = rec(1, 5, NOW - 10, "a:1");
    let b = rec(1, 5, NOW - 10, "b:1");
    let (winner, loser) = if a.signature > b.signature {
        (a, b)
    } else {
        (b, a)
    };
    let mut s = RecordStore::new();
    s.put(winner.clone(), NOW).unwrap();
    assert_eq!(s.put(winner.clone(), NOW).unwrap(), PutOutcome::Superseded);
    assert_eq!(s.put(loser, NOW).unwrap(), PutOutcome::Superseded);
    assert_eq!(s.get(&winner.name), Some(&winner));
}

#[test]
fn a_higher_seq_beats_a_later_publication_in_either_order() {
    let newer_seq = rec(1, 6, NOW - 500, "seq6:1");
    let newer_time = rec(1, 5, NOW - 1, "seq5:1");
    let (ab, ba) = both_orders(&newer_seq, &newer_time);
    let name = newer_seq.name.clone();
    assert_eq!(ab.get(&name), Some(&newer_seq));
    assert_eq!(ba.get(&name), Some(&newer_seq));
}

#[test]
fn equal_seq_tombstones_keep_the_later_in_either_order() {
    let first = tomb(1, 5, NOW - 100);
    let second = tomb(1, 5, NOW - 10);
    let (ab, ba) = both_orders(&first, &second);
    let name = first.name.clone();
    assert_eq!(ab.get(&name), Some(&second));
    assert_eq!(ba.get(&name), Some(&second));
}

// ---- 6. convergence over every delivery order --------------------------------

/// Offer `records` (all of one name) to fresh stores in many orders and check
/// that every store ends holding `expected`.
fn assert_every_order_converges(records: &[NameRecord], expected: &NameRecord) {
    let n = records.len();
    let mut orders: Vec<Vec<usize>> = vec![(0..n).collect(), (0..n).rev().collect()];
    // A fixed-seed generator, so a failure reproduces.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..60 {
        let mut order: Vec<usize> = (0..n).collect();
        for i in (1..n).rev() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let j = ((state >> 33) as usize) % (i + 1);
            order.swap(i, j);
        }
        orders.push(order);
    }
    for order in orders {
        let mut s = RecordStore::new();
        for &i in &order {
            s.put(records[i].clone(), NOW).unwrap();
        }
        assert_eq!(s.len(), 1, "order {order:?}");
        assert_eq!(s.get(&expected.name), Some(expected), "order {order:?}");
    }
}

#[test]
fn every_delivery_order_ends_with_the_same_record_when_the_winner_is_a_record() {
    let records = vec![
        rec(1, 1, NOW - 1_000, "a:1"),
        rec(1, 2, NOW - 500, "b:1"),
        tomb(1, 3, NOW - 1_000),
        rec(1, 3, NOW - 100, "c:1"),
        rec(1, 4, NOW - 900, "d:1"),
        rec(1, 4, NOW - 900, "e:1"),
    ];
    // seq 4 beats everything below it; the last two tie on seq and time, so the
    // greater signature decides.
    let expected = if records[4].signature > records[5].signature {
        records[4].clone()
    } else {
        records[5].clone()
    };
    assert_every_order_converges(&records, &expected);
}

#[test]
fn every_delivery_order_ends_with_the_same_record_when_the_winner_is_a_tombstone() {
    let records = vec![
        rec(2, 5, NOW - 100, "a:1"),
        tomb(2, 5, NOW - 1_000),
        tomb(2, 5, NOW - 800),
        rec(2, 5, NOW - 50, "b:1"),
        rec(2, 2, NOW - 10, "c:1"),
        tomb(2, 1, NOW - 10),
    ];
    // At seq 5 a tombstone beats any record whatever the times, and of the two
    // tombstones the later publication wins.
    let expected = records[2].clone();
    assert!(expected.is_tombstone());
    assert_every_order_converges(&records, &expected);
}

// ---- 4. eviction, expiry and tombstone lifetime ------------------------------

/// The seeds `1..=12` ordered nearest first by distance of their name key from
/// `home`, using the library's own distance.
fn by_distance(home: &NameKey) -> Vec<u8> {
    let mut seeds: Vec<u8> = (1..=12).collect();
    seeds.sort_by_key(|s| home.distance(&name_of(*s).key()));
    seeds
}

#[test]
fn a_full_store_evicts_the_record_furthest_from_home() {
    let home = NameKey::of(b"churn-home");
    let order = by_distance(&home);
    let mut s = RecordStore::with_limits(home, 3);
    assert_eq!(s.capacity(), 3);

    for &seed in &order[5..8] {
        assert_eq!(
            s.put(rec(seed, 1, NOW, "h:1"), NOW).unwrap(),
            PutOutcome::Inserted
        );
    }
    // Nearer than everything held: admitted, and the furthest held goes.
    assert_eq!(
        s.put(rec(order[0], 1, NOW, "h:1"), NOW).unwrap(),
        PutOutcome::Inserted
    );
    assert_eq!(s.len(), 3);
    assert!(s.get(&name_of(order[7])).is_none(), "furthest was evicted");
    assert!(s.get(&name_of(order[0])).is_some());

    // Further than everything held: refused, nothing displaced.
    assert_eq!(
        s.put(rec(order[11], 1, NOW, "h:1"), NOW).unwrap(),
        PutOutcome::Rejected
    );
    assert_eq!(s.len(), 3);
    assert!(s.get(&name_of(order[11])).is_none());

    // Nearer than the furthest now held (order[6]): admitted, that one goes.
    assert_eq!(
        s.put(rec(order[1], 1, NOW, "h:1"), NOW).unwrap(),
        PutOutcome::Inserted
    );
    assert!(s.get(&name_of(order[6])).is_none());
    for kept in [order[0], order[1], order[5]] {
        assert!(s.get(&name_of(kept)).is_some(), "seed {kept} should remain");
    }
}

#[test]
fn replacing_a_held_name_at_capacity_evicts_nothing() {
    let home = NameKey::of(b"churn-home");
    let order = by_distance(&home);
    let mut s = RecordStore::with_limits(home, 2);
    s.put(rec(order[3], 1, NOW, "h:1"), NOW).unwrap();
    s.put(rec(order[9], 1, NOW, "h:1"), NOW).unwrap();
    // The furthest name is updated in place, not evicted to make room for itself.
    assert_eq!(
        s.put(rec(order[9], 2, NOW, "h:2"), NOW).unwrap(),
        PutOutcome::Updated
    );
    assert_eq!(s.len(), 2);
    assert!(s.get(&name_of(order[3])).is_some());
    assert_eq!(s.get(&name_of(order[9])).unwrap().seq, 2);
}

/// Documented in `RecordStore::put` (decision 52): a live record is evicted
/// before a tombstone, so a nearer arrival does not cost the furthest tombstone
/// its place.
#[test]
fn a_full_store_of_live_records_and_a_tombstone_keeps_the_tombstone() {
    let home = NameKey::of(b"churn-home");
    let order = by_distance(&home);
    let (near, mid, far) = (order[0], order[5], order[11]);
    let mut s = RecordStore::with_limits(home, 2);
    s.put(tomb(far, 2, NOW), NOW).unwrap();
    s.put(rec(mid, 1, NOW, "h:1"), NOW).unwrap();
    assert!(s.is_revoked(&name_of(far), NOW));
    assert_eq!(
        s.put(rec(far, 1, NOW, "h:1"), NOW).unwrap(),
        PutOutcome::Superseded,
        "while held, the tombstone blocks the old record"
    );

    // A nearer record arrives: the live record goes, though the tombstone is
    // the furthest.
    assert_eq!(
        s.put(rec(near, 1, NOW, "h:1"), NOW).unwrap(),
        PutOutcome::Inserted
    );
    assert!(s.is_revoked(&name_of(far), NOW));
    assert!(s.get(&name_of(mid)).is_none());
    assert_eq!(
        s.put(rec(far, 1, NOW, "h:1"), NOW).unwrap(),
        PutOutcome::Superseded
    );
}

/// A tombstone flood cannot exceed its share of capacity, cannot push the live
/// records out, and cannot push a held tombstone out: what is beyond the share is
/// refused and counted (spec 02, 10.10 decision 54).
#[test]
fn a_tombstone_flood_is_refused_and_counted_and_the_held_tombstones_stay() {
    let home = NameKey::of(b"churn-home");
    let order = by_distance(&home);
    let mut s = RecordStore::with_limits(home, 6);
    assert_eq!(s.tombstone_limit(), 3);
    for &seed in &order[0..3] {
        s.put(rec(seed, 1, NOW, "h:1"), NOW).unwrap();
    }
    for (i, &seed) in order[3..12].iter().enumerate() {
        s.put(tomb(seed, 2, NOW - 100 + i as u64), NOW).unwrap();
        assert!(s.tombstone_count() <= 3);
        assert!(s.len() <= 6);
    }
    for &seed in &order[0..3] {
        assert!(s.get(&name_of(seed)).is_some(), "live seed {seed} stayed");
    }
    // The three tombstones held first are the ones held; nine arrived, six were
    // refused and counted.
    for &seed in &order[3..6] {
        assert!(s.is_revoked(&name_of(seed), NOW));
    }
    for &seed in &order[6..12] {
        assert!(s.get(&name_of(seed)).is_none());
    }
    assert_eq!(s.tombstone_count(), 3);
    assert_eq!((s.tombstones_refused(), s.tombstones_evicted()), (6, 0));
}

/// A tombstone survives capacity pressure that evicts ordinary records, and
/// keeps blocking the record it revoked while that pressure lasts.
#[test]
fn a_tombstone_survives_capacity_pressure_that_evicts_ordinary_records() {
    let home = NameKey::of(b"churn-home");
    let order = by_distance(&home);
    let far = order[11];
    let mut s = RecordStore::with_limits(home, 4);
    s.put(rec(far, 1, NOW - 10, "h:1"), NOW).unwrap();
    s.put(tomb(far, 2, NOW), NOW).unwrap();
    // Ordinary records, nearer and nearer, each costing the furthest of them.
    for &seed in order[0..11].iter().rev() {
        s.put(rec(seed, 1, NOW, "h:1"), NOW).unwrap();
        assert!(s.is_revoked(&name_of(far), NOW), "after seed {seed}");
        assert!(s.len() <= 4);
    }
    assert_eq!(s.tombstone_count(), 1);
    assert_eq!(
        s.put(rec(far, 1, NOW - 10, "h:1"), NOW).unwrap(),
        PutOutcome::Superseded,
        "the replay of the revoked record is refused throughout"
    );
    assert_eq!((s.tombstones_refused(), s.tombstones_evicted()), (0, 0));
}

/// The retention bound (spec 02, 3.7 and 10.12): a tombstone is held until
/// `published_at + MAX_RECORD_TTL_SECS`, and a record it supersedes, signed
/// before it with a lifetime at most the maximum, has lapsed by then, so the
/// tombstone can go and the older record is refused on its own.
#[test]
fn at_the_end_of_its_window_the_older_record_has_lapsed_on_its_own() {
    let max = u64::from(MAX_RECORD_TTL_SECS);
    // The longest-lived record the tombstone can supersede: the maximum lifetime,
    // published up to a second before it (same seq order as publication order).
    let old = rec_ttl(1, 1, NOW - 1, MAX_RECORD_TTL_SECS);
    let t = tomb(1, 2, NOW);
    assert_eq!(t.expires_at(), NOW + max);
    assert!(old.expires_at() <= t.expires_at());

    let mut s = RecordStore::new();
    s.put(old.clone(), NOW).unwrap();
    s.put(t.clone(), NOW).unwrap();
    // Until the very last second of its window the tombstone refuses the replay.
    assert_eq!(
        s.put(old.clone(), NOW + max - 1).unwrap(),
        PutOutcome::Superseded
    );
    assert!(s.is_revoked(&t.name, NOW + max - 1));

    // At the end of the window the tombstone may go (a sweep drops it) and the
    // older record is already expired: offered again it is never served.
    assert!(old.is_expired(NOW + max));
    assert_eq!(s.sweep_expired(NOW + max), 1);
    assert_eq!(s.put(old.clone(), NOW + max).unwrap(), PutOutcome::Inserted);
    assert!(s.get_fresh(&old.name, NOW + max).is_none());
    assert!(s.providers_of("web.search", NOW + max).is_empty());
}

/// What eviction of the last resort does not change: a tombstone given up
/// because the store is full of nothing but tombstones stops blocking the
/// record it revoked, so the name can be resurrected while that record lives.
/// Only a `retire` entry of a succession log is permanent. The place for
/// tombstones is half of capacity, so this needs a one-place store.
#[test]
fn a_tombstone_given_up_for_want_of_any_other_room_stops_blocking() {
    let mut s = RecordStore::with_capacity(1);
    assert_eq!(s.tombstone_limit(), 1);
    s.put(tomb(1, 2, NOW - 10), NOW).unwrap();
    assert_eq!(
        s.put(rec(1, 1, NOW, "h:1"), NOW).unwrap(),
        PutOutcome::Superseded,
        "while held, the tombstone blocks the old record"
    );

    // A live record of another name takes the only place: no live record was
    // held, so the tombstone is the victim, and it is counted.
    assert_eq!(
        s.put(rec(2, 1, NOW, "h:1"), NOW).unwrap(),
        PutOutcome::Inserted
    );
    assert!(!s.is_revoked(&name_of(1), NOW));
    assert_eq!(s.tombstones_evicted(), 1);
}

#[test]
fn an_expired_record_is_hidden_before_a_sweep_and_gone_after() {
    let mut s = RecordStore::new();
    let mut short = NameRecord::new(name_of(1), 1, NOW)
        .unwrap()
        .with_ttl(100)
        .with_capability("web.search");
    short.sign(&sk(1)).unwrap();
    let long = rec_ttl(2, 1, NOW, 5_000);
    s.put(short.clone(), NOW).unwrap();
    s.put(long.clone(), NOW).unwrap();

    // One second before the expiry instant it is fresh; at the instant it is not.
    assert!(s.get_fresh(&short.name, NOW + 99).is_some());
    assert!(s.get_fresh(&short.name, NOW + 100).is_none());
    assert!(s.providers_of("web.search", NOW + 100).is_empty());
    // Still held, so still counted, until swept.
    assert!(s.get(&short.name).is_some());
    assert_eq!(s.len(), 2);

    assert_eq!(s.sweep_expired(NOW + 100), 1);
    assert_eq!(s.len(), 1);
    assert!(s.get(&short.name).is_none());
    assert!(s.capability_terms().is_empty());
    assert!(s.get_fresh(&long.name, NOW + 100).is_some());
    assert_eq!(
        s.sweep_expired(NOW + 100),
        0,
        "a second sweep finds nothing"
    );
}

#[test]
fn a_tombstone_outlives_the_record_it_revokes_for_its_own_lifetime() {
    let max = u64::from(MAX_RECORD_TTL_SECS);
    let old = rec_ttl(1, 1, NOW, 3_600);
    let t = tomb(1, 2, NOW);
    let name = old.name.clone();

    let mut s = RecordStore::new();
    s.put(old.clone(), NOW).unwrap();
    assert_eq!(s.put(t.clone(), NOW).unwrap(), PutOutcome::Updated);

    // Long after the old record lapsed, the tombstone still revokes the name and
    // refuses a replay of it and a record of the same seq.
    let later = NOW + 3_600 * 24;
    assert!(old.is_expired(later));
    assert!(s.is_revoked(&name, later));
    assert_eq!(s.put(old.clone(), later).unwrap(), PutOutcome::Superseded);
    assert_eq!(
        s.put(rec(1, 2, later, "same-seq:1"), later).unwrap(),
        PutOutcome::Superseded
    );
    assert!(s.is_revoked(&name, NOW + max - 1));

    // At the end of its lifetime it no longer revokes: the name is unknown, not
    // revoked, though the lapsed tombstone is still held until a sweep.
    assert!(!s.is_revoked(&name, NOW + max));
    assert!(s.get_fresh(&name, NOW + max).is_none());
    assert!(s.get(&name).is_some());
    assert_eq!(s.sweep_expired(NOW + max), 1);
    assert!(s.is_empty());

    // Swept, the expired old record can be offered again; it is held but, being
    // long expired, is never served.
    assert_eq!(s.put(old, NOW + max).unwrap(), PutOutcome::Inserted);
    assert!(s.get_fresh(&name, NOW + max).is_none());
}

#[test]
fn a_tombstone_blocks_equal_and_lower_seq_in_any_arrival_order_but_yields_to_a_higher_one() {
    let t = tomb(1, 4, NOW);
    for order in [[0usize, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let inputs = [rec(1, 1, NOW, "a:1"), rec(1, 4, NOW, "b:1"), t.clone()];
        let mut s = RecordStore::new();
        for i in order {
            s.put(inputs[i].clone(), NOW).unwrap();
        }
        assert!(s.get(&t.name).unwrap().is_tombstone(), "order {order:?}");
        assert_eq!(
            s.put(rec(1, 5, NOW, "c:1"), NOW).unwrap(),
            PutOutcome::Updated
        );
        assert!(!s.is_revoked(&t.name, NOW));
    }
}

// ---- 5. restart --------------------------------------------------------------

#[cfg(feature = "storage")]
mod restart {
    use super::*;
    use spine_name::{LocalResolver, NameError, Resolver};
    use spine_storage::InMemoryBackend;
    use std::sync::Arc;

    fn open(backend: &Arc<InMemoryBackend>, now: u64) -> LocalResolver {
        LocalResolver::persistent(move || now, backend.clone()).unwrap()
    }

    fn long(seed: u8, seq: u64, at: u64, endpoint: &str) -> NameRecord {
        let key = sk(seed);
        let mut r = NameRecord::new(name_of(seed), seq, at)
            .unwrap()
            .with_ttl(100_000)
            .with_endpoint(Endpoint::new("tcp", endpoint));
        r.sign(&key).unwrap();
        r
    }

    #[tokio::test]
    async fn a_reopened_resolver_holds_the_same_records_and_refuses_a_stale_seq() {
        let backend = Arc::new(InMemoryBackend::new());
        let a = long(1, 3, NOW, "a:1");
        let b = long(2, 1, NOW, "b:1");
        let c_old = long(3, 2, NOW, "c:1");
        let c_tomb = tomb(3, 4, NOW);
        {
            let r = open(&backend, NOW);
            r.publish(a.clone()).unwrap();
            r.publish(b.clone()).unwrap();
            r.publish(c_old.clone()).unwrap();
            r.publish(c_tomb.clone()).unwrap();
        }

        let r = open(&backend, NOW + 10);
        assert_eq!(r.resolve(&a.name).await.unwrap().record, a);
        assert_eq!(r.resolve(&b.name).await.unwrap().record, b);
        assert!(matches!(
            r.resolve(&c_tomb.name).await,
            Err(NameError::Revoked(_))
        ));
        assert_eq!(r.local_len(), 3);
        assert_eq!(r.published_records().unwrap().len(), 3);

        // A lower seq is refused, an equal seq published earlier is too, and the
        // tombstone still blocks lower and equal seq of its name.
        assert_eq!(
            r.publish(long(1, 2, NOW + 10, "stale:1")),
            Err(NameError::StalePublication)
        );
        assert_eq!(
            r.publish(long(1, 3, NOW - 5, "rival:1")),
            Err(NameError::StalePublication)
        );
        r.publish(a.clone()).unwrap();
        for seq in [1, 2, 4] {
            assert_eq!(
                r.publish(long(3, seq, NOW + 10, "replay:1")),
                Err(NameError::StalePublication),
                "seq {seq} against the held tombstone"
            );
        }
        assert_eq!(r.resolve(&a.name).await.unwrap().record, a);

        // A higher seq is accepted and is what the next reopen sees.
        let newer = long(1, 4, NOW + 10, "newer:1");
        r.publish(newer.clone()).unwrap();
        drop(r);
        let r = open(&backend, NOW + 20);
        assert_eq!(r.resolve(&a.name).await.unwrap().record, newer);
        assert_eq!(
            r.publish(a.clone()),
            Err(NameError::StalePublication),
            "the superseded record cannot come back after another restart"
        );
    }

    #[tokio::test]
    async fn a_lapsed_tombstone_still_holds_its_sequence_across_a_restart() {
        let backend = Arc::new(InMemoryBackend::new());
        let t = tomb(1, 4, NOW);
        {
            let r = open(&backend, NOW);
            r.publish(long(1, 2, NOW, "a:1")).unwrap();
            r.publish(t.clone()).unwrap();
        }
        let later = NOW + u64::from(MAX_RECORD_TTL_SECS) + 10;
        let r = open(&backend, later);
        // Lapsed: the name is unknown, not revoked.
        assert!(matches!(
            r.resolve(&t.name).await,
            Err(NameError::NotFound(_))
        ));
        assert_eq!(r.local_len(), 0);
        // But the publisher's sequence floor survives in the backend.
        assert_eq!(
            r.publish(long(1, 3, later, "lower:1")),
            Err(NameError::StalePublication)
        );
        let reborn = long(1, 5, later, "reborn:1");
        r.publish(reborn.clone()).unwrap();
        assert_eq!(r.resolve(&reborn.name).await.unwrap().record, reborn);
    }
}
