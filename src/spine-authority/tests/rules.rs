//! Rule-level tests. Each test names the one line of the crate it pins and
//! says what change to that line it would catch. Nothing here runs a mutation
//! tool: the claim is that the assertions below each differ in outcome if the
//! named line is changed in the way the comment says, which can be checked by
//! reading the line and the assertion together.
//!
//! The same rules are also touched by the broader tests in `attenuation.rs`,
//! `steps.rs` and `ledger.rs`; those are cited where they overlap and not
//! repeated.

mod common;

use common::*;
use spine_authority::{
    is_attenuation_of, verify, Broadening, Chain, ChargeError, Decision, Denial, Grant, Invocation,
    LedgerConfig, MemoryLedger, RevocationSet, UsageLedger,
};

/// Verifies `w`'s chain and invocation at `now`, against `ledger`.
fn run_at(
    w: &World,
    grants: &[Grant],
    now: u64,
    skew: u64,
    ledger: &MemoryLedger,
) -> Result<Decision, Denial> {
    let mut body = w.inv.clone();
    body.time = now;
    body.exp = now + 60;
    body.leaf = grants.last().unwrap().id().unwrap();
    let inv = Invocation::sign(&w.keys[3], body).unwrap();
    let roots = w.roots();
    let mut c = ctx(w, &roots);
    c.now = now;
    c.skew_secs = skew;
    verify(
        &Chain::new(grants.to_vec()),
        &inv,
        &c,
        &RevocationSet::current(now),
        ledger,
    )
}

fn run(w: &World, grants: &[Grant]) -> Result<Decision, Denial> {
    run_at(w, grants, NOW, 0, &MemoryLedger::new())
}

// ---------------------------------------------------------------------------
// (a) a path prefix matches by component
// ---------------------------------------------------------------------------

/// Pins `scope.rs`, in `starts_with_segments`:
///
/// ```text
/// path.len() >= prefix.len() && path[..prefix.len()] == *prefix
/// ```
///
/// It would catch: comparing the paths as one string (`/data/reportsX` would
/// match `/data/reports`), `>=` changed to `>` (a prefix would not contain its
/// own base), `==` changed to `!=`, and the length test dropped (a path
/// shorter than the prefix would panic or match). `covered_by` uses the same
/// function in `starts_with_segments(&self.path, &outer.path)`, and step 10 in
/// `verification.rs` calls `contains`, so both are asserted, and the last
/// assertion goes through `verify`.
///
/// Overlaps `attenuation.rs` `a_prefix_contains_by_segment_never_by_raw_string`
/// and `pattern_coverage_is_a_partial_order`; this one adds the equal-length
/// sibling (`/data/reportsX` against `/data/reports`) in both functions and
/// the chain-level refusal.
#[test]
fn a_path_prefix_matches_by_component() {
    let k = key(1);
    let base = prefix(&k, "/data/reports");

    // `contains`.
    assert!(base.contains(&name(&k, "/data/reports")));
    assert!(base.contains(&name(&k, "/data/reports/q3")));
    assert!(!base.contains(&name(&k, "/data/reportsX")));
    assert!(!base.contains(&name(&k, "/data/reportsX/q3")));
    assert!(!base.contains(&name(&k, "/data/report")));
    assert!(!base.contains(&name(&k, "/data")));

    // `covered_by`, the second use of the same function.
    assert!(prefix(&k, "/data/reports/q3").covered_by(&base));
    assert!(prefix(&k, "/data/reports").covered_by(&base));
    assert!(!prefix(&k, "/data/reportsX").covered_by(&base));
    assert!(!prefix(&k, "/data/reportsX/q3").covered_by(&base));
    assert!(!prefix(&k, "/data").covered_by(&base));

    // Through `verify`: the last grant is the prefix `/data/reports` (the
    // middle grant's own pattern, so attenuation holds).
    let mut w = World::new();
    w.bodies[2].res = vec![prefix(&w.keys[0], "/data/reports")];
    let grants = w.grants();
    assert!(run(&w, &grants).is_ok());
    w.inv.res = vec![name(&w.keys[0], "/data/reports")];
    assert!(run(&w, &grants).is_ok());
    w.inv.res = vec![name(&w.keys[0], "/data/reportsX/q3")];
    assert_eq!(run(&w, &grants), Err(Denial::ResourceNotCovered));
}

// ---------------------------------------------------------------------------
// (b) a prefix child under an exact parent is refused
// ---------------------------------------------------------------------------

/// Pins `scope.rs`, in `ResourcePattern::covered_by`, the last line of the
/// body:
///
/// ```text
/// !self.prefix && self.path == outer.path
/// ```
///
/// It would catch dropping `!self.prefix` (a prefix grant over `/x` would
/// then count as covered by an exact grant of `/x` and so would be allowed to
/// widen it to everything under `/x`), and `==` changed to `!=`. The
/// converse, an exact child under a prefix parent of the same path, is
/// accepted, so the test also fails if the line is made to refuse too much.
///
/// Overlaps `attenuation.rs` `each_broadening_is_named`, case "resource exact
/// to prefix", which checks the refusal only through `is_attenuation_of`;
/// here it is also checked through `verify`, as `Denial::Broadened`.
#[test]
fn a_child_with_prefix_under_a_parent_without_it_is_refused() {
    let mut w = World::new();
    let q3 = "/data/reports/q3";
    w.bodies[1].res = vec![exact(&w.keys[0], q3)];
    w.bodies[2].res = vec![prefix(&w.keys[0], q3)];
    let grants = w.grants();
    assert_eq!(
        is_attenuation_of(&grants[2], &grants[1]),
        Err(Broadening::Resource)
    );
    assert_eq!(run(&w, &grants), Err(Denial::Broadened));

    // The other way round, and the same pattern in both, are fine.
    w.bodies[1].res = vec![prefix(&w.keys[0], q3)];
    w.bodies[2].res = vec![exact(&w.keys[0], q3)];
    let grants = w.grants();
    assert_eq!(is_attenuation_of(&grants[2], &grants[1]), Ok(()));
    assert!(run(&w, &grants).is_ok());
    w.bodies[1].res = vec![exact(&w.keys[0], q3)];
    w.bodies[2].res = vec![exact(&w.keys[0], q3)];
    let grants = w.grants();
    assert_eq!(is_attenuation_of(&grants[2], &grants[1]), Ok(()));
}

// ---------------------------------------------------------------------------
// (c) nbf and exp are checked on every grant of the chain
// ---------------------------------------------------------------------------

/// Pins `verification.rs`, step 7:
///
/// ```text
/// if ctx.now.saturating_add(skew) < grant.body.nbf { return Err(Denial::NotYetValid); }
/// if ctx.now >= grant.body.exp { return Err(Denial::Expired); }
/// ```
///
/// inside `for grant in &chain.grants`. It would catch `<` changed to `<=`
/// (not valid at the very second `nbf`), `>=` changed to `>` (valid at the
/// second `exp`), the skew moved onto the expiry (an expiry would be
/// extended), and the skew dropped from the start.
///
/// What this cannot catch: reducing the loop to the last grant only. Step 6
/// has already refused every chain in which a child's window is not inside its
/// parent's, so the leaf's window decides alone, and such a change cannot be
/// seen from outside. That is asserted below (a chain whose root window is
/// narrower than the leaf's is `Broadened`, never `Expired`), which is the
/// reason the loop is defence in depth and not a second rule. A change that
/// looked only at the first grant is caught: the standard chain has the root
/// widest, and the last block of the test fails for it. The same chain at the
/// standard windows is in `steps.rs` `step_7_not_yet_valid_and_skew` and
/// `step_7_expired_and_skew_never_extends_an_expiry`.
#[test]
fn nbf_and_exp_are_checked_on_every_grant() {
    // All three grants share the window [3000, 7000), which attenuation allows.
    let mut w = World::new();
    for body in w.bodies.iter_mut() {
        body.nbf = 3_000;
        body.exp = 7_000;
    }
    let grants = w.grants();
    let at = |now: u64, skew: u64| run_at(&w, &grants, now, skew, &MemoryLedger::new());
    assert_eq!(at(2_999, 0), Err(Denial::NotYetValid));
    assert!(at(3_000, 0).is_ok(), "valid at the second nbf");
    assert!(at(6_999, 0).is_ok(), "valid at the last second before exp");
    assert_eq!(
        at(7_000, 0),
        Err(Denial::Expired),
        "expired at the second exp"
    );
    // Skew softens the start and never the end.
    assert!(at(2_990, 10).is_ok());
    assert_eq!(at(2_989, 10), Err(Denial::NotYetValid));
    assert_eq!(at(7_000, 10), Err(Denial::Expired));
    assert_eq!(at(7_009, 10), Err(Denial::Expired));

    // A chain whose root window ends before the leaf's is refused at step 6,
    // so a root that expired first can never be what step 7 sees.
    let mut narrow_root = World::new();
    narrow_root.bodies[0].exp = 4_000;
    let grants = narrow_root.grants();
    assert_eq!(run(&narrow_root, &grants), Err(Denial::Broadened));

    // The standard windows are nested (root 1000..10000, middle 1000..9000,
    // leaf 2000..8000). At 1999 the leaf has not started although the other two
    // have, and at 8000 the leaf has ended although the other two have not.
    let standard = World::new();
    let grants = standard.grants();
    let at = |now: u64| run_at(&standard, &grants, now, 0, &MemoryLedger::new());
    assert_eq!(at(1_999), Err(Denial::NotYetValid));
    assert_eq!(at(8_000), Err(Denial::Expired));
}

// ---------------------------------------------------------------------------
// (d) a grant with delegable 0 cannot have a child
// ---------------------------------------------------------------------------

/// Pins `attenuation.rs`, in `body_is_attenuation_of`:
///
/// ```text
/// if child.delegable >= parent.delegable {
/// ```
///
/// It would catch `>=` changed to `>` (a grant with `delegable` 0 would then
/// allow a child that also has 0, a chain that never ends), the test removed,
/// and the direction reversed. A parent of 0 admits no child at all, whatever
/// the child's number, since no `u32` is below 0; a parent of 1 admits a child
/// of 0 and refuses a child of 1, so the line is not refusing too much.
///
/// Overlaps `attenuation.rs` `each_broadening_is_named` ("delegable equal" and
/// "delegable higher", with a parent of 2); the parent of 0 is the case that
/// test does not reach.
#[test]
fn a_grant_with_delegable_zero_cannot_have_a_child() {
    let mut w = World::new();
    assert_eq!(w.bodies[2].delegable, 0, "the standard last grant");
    let delegate = key(5);
    // A fourth grant, issued by the last grant's audience.
    let child_of_last = |w: &World, delegable: u32| {
        let mut child = w.bodies[2].clone();
        child.iss = public(&w.keys[3]);
        child.aud = public(&delegate);
        child.nonce = [9u8; 16];
        child.delegable = delegable;
        child
    };
    for delegable in [0u32, 1, 7, u32::MAX] {
        let mut chain = w.bodies.clone();
        chain.push(child_of_last(&w, delegable));
        let mut longer = World::new();
        longer.bodies = chain;
        let grants = longer.grants();
        assert_eq!(
            is_attenuation_of(&grants[3], &grants[2]),
            Err(Broadening::Delegable),
            "a child of {delegable} under a grant with delegable 0"
        );
        // The invocation is the delegate's own, so the cheap checks pass and the
        // chain is refused for what is wrong with it.
        let mut body = longer.inv.clone();
        body.invoker = public(&delegate);
        body.time = NOW;
        body.exp = NOW + 60;
        body.leaf = grants[3].id().unwrap();
        let inv = Invocation::sign(&delegate, body).unwrap();
        let roots = longer.roots();
        let mut c = ctx(&longer, &roots);
        c.now = NOW;
        assert_eq!(
            verify(
                &Chain::new(grants.clone()),
                &inv,
                &c,
                &RevocationSet::current(NOW),
                &MemoryLedger::new(),
            ),
            Err(Denial::Broadened)
        );
    }

    // A parent of 1 admits a child of 0, and refuses a child of 1.
    w.bodies[2].delegable = 1;
    let mut with_zero = w.bodies.clone();
    with_zero.push(child_of_last(&w, 0));
    let mut longer = World::new();
    longer.bodies = with_zero;
    let grants = longer.grants();
    assert_eq!(is_attenuation_of(&grants[3], &grants[2]), Ok(()));
    let mut with_one = w.bodies.clone();
    with_one.push(child_of_last(&w, 1));
    longer.bodies = with_one;
    let grants = longer.grants();
    assert_eq!(
        is_attenuation_of(&grants[3], &grants[2]),
        Err(Broadening::Delegable)
    );
}

// ---------------------------------------------------------------------------
// (e) a nonce is recorded only when every check passed
// ---------------------------------------------------------------------------

/// Pins `state.rs`, in `MemoryLedger::plan_charge`, the point where the
/// `ChargePlan` that carries the nonce is built, which is the last statement of
/// the function, after every check (`MalformedDecision`, the floor, a seen
/// nonce, `LimitExhausted`, `LedgerFull`), and that `commit` is the only
/// writer. It would catch moving the nonce insert earlier (a charge that fails
/// for a limit or a full table would leave the nonce behind and the same,
/// still unused, invocation would then be refused as a replay), and a `verify`
/// that wrote to the ledger (it takes `&dyn UsageLedger`, which has no write
/// method, so every refusal below leaves the ledger as it was).
///
/// Overlaps `ledger.rs` `a_chain_whose_third_grant_is_exhausted_charges_nothing`
/// (the `LimitExhausted` case of the first half); the step 10 refusal, the
/// full-table refusal and the retry with the same nonce are what this adds.
#[test]
fn a_nonce_is_recorded_only_when_every_check_passed() {
    let mut w = World::new();
    let grants = w.grants();
    let leaf = grants.last().unwrap().id().unwrap();
    let invoker = public(&w.keys[3]);
    let nonce = w.inv.nonce;

    // Refused at step 10, then at step 11: no nonce.
    let mut ledger = MemoryLedger::new();
    w.inv.res = vec![name(&w.keys[0], "/data/elsewhere")];
    assert_eq!(
        run_at(&w, &grants, NOW, 0, &ledger),
        Err(Denial::ResourceNotCovered)
    );
    assert!(!ledger.nonce_seen(&invoker, &nonce));
    assert_eq!(ledger.nonce_count(), 0);
    w.inv = World::new().inv;
    ledger.preload(leaf, 10, 0, 0);
    assert_eq!(
        run_at(&w, &grants, NOW, 0, &ledger),
        Err(Denial::LimitExhausted)
    );
    assert!(!ledger.nonce_seen(&invoker, &nonce));
    assert_eq!(ledger.nonce_count(), 0);

    // The same nonce, now with a verdict that passes, is accepted once.
    let mut ledger = MemoryLedger::new();
    let decision = run_at(&w, &grants, NOW, 0, &ledger).unwrap();
    assert_eq!(ledger.nonce_count(), 0, "verifying records nothing");
    ledger.charge(&decision).unwrap();
    assert!(ledger.nonce_seen(&invoker, &nonce));
    assert_eq!(
        run_at(&w, &grants, NOW, 0, &ledger),
        Err(Denial::NonceReplayed)
    );

    // A charge refused because the table is full records nothing either, so
    // the same decision goes through once there is room.
    let mut full = MemoryLedger::with_config(LedgerConfig {
        max_nonces: 1,
        max_grants: 16,
        ..LedgerConfig::default()
    });
    let other = run_at(
        &{
            let mut other = World::new();
            other.inv.nonce = [8u8; 16];
            other
        },
        &grants,
        NOW,
        0,
        &full,
    )
    .unwrap();
    full.charge(&other).unwrap();
    assert_eq!(full.charge(&decision), Err(ChargeError::LedgerFull));
    assert!(!full.nonce_seen(&invoker, &nonce));
    assert_eq!(full.nonce_count(), 1);
    assert_eq!(full.grant_count(), 3, "only the first charge made records");
    let mut room = MemoryLedger::new();
    assert_eq!(room.charge(&decision), Ok(()));
}

/// A bad signature leaves nothing behind. The nonce lookup runs before the
/// invocation signature is checked (decision P63), which is safe only while
/// that lookup is a read: an invocation with a fresh nonce and a signature
/// that does not verify is refused, records no nonce and does not move the
/// low-water mark, and the same nonce under a good signature is then accepted.
#[test]
fn a_bad_signature_records_no_nonce_and_moves_no_mark() {
    let w = World::new();
    let grants = w.grants();
    let invoker = public(&w.keys[3]);
    let mut body = w.inv.clone();
    body.time = NOW;
    body.exp = NOW + 60;
    body.leaf = grants.last().unwrap().id().unwrap();
    let good = Invocation::sign(&w.keys[3], body).unwrap();
    let mut bad = good.clone();
    bad.signature[0] ^= 1;

    let roots = w.roots();
    let c = ctx(&w, &roots);
    let mut ledger = MemoryLedger::new();
    let before = ledger.floor();
    let check = |inv: &Invocation, ledger: &MemoryLedger| {
        verify(
            &Chain::new(grants.clone()),
            inv,
            &c,
            &RevocationSet::current(NOW),
            ledger,
        )
    };
    assert_eq!(check(&bad, &ledger), Err(Denial::InvocationSignature));
    assert!(!ledger.nonce_seen(&invoker, &w.inv.nonce));
    assert_eq!(ledger.nonce_count(), 0);
    assert_eq!(ledger.floor(), before);

    let decision = check(&good, &ledger).unwrap();
    ledger.charge(&decision).unwrap();
    assert!(ledger.nonce_seen(&invoker, &w.inv.nonce));
}
