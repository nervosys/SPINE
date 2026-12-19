//! Providers ranked by the caller's own trust policy.
//!
//! The node orders (and may truncate) provider lists by a value the provider
//! chooses: its endpoint count. This module ranks client-side by nothing the
//! provider declares. Only the key in the signed name counts.
use crate::resources::authorise;
use crate::AgentClient;
use anyhow::{Context, Result};
use spine_name::{content_hash, NameRecord, ProviderAttestation, SuccessionLog};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use tokio::io::{AsyncRead, AsyncWrite};

/// Which provider keys a caller trusts, and how much, for ranking the answer
/// to "who provides this capability".
///
/// Ranking (`rank`): distrusted providers are removed; with
/// `require_trusted(true)` providers the policy does not name are removed; the
/// rest are ordered by the caller's weight, highest first, with unknown
/// providers after every trusted one; ties (all unknown providers, and equally
/// weighted ones) are ordered by `SHA-256(seed || provider key)`. The provider
/// cannot influence that: its key is its identity, and no self-declared field
/// (endpoint count, metadata, publication time) is read. `rank` is
/// deterministic: no clock, no randomness.
///
/// The default seed is all zeros, so every caller with the default sees the
/// same order of unknown providers. A caller that wants its load spread across
/// providers should set its own key, or a random value, with [`Self::with_seed`].
///
/// A name that is not under a key cannot be trusted or distrusted and is an
/// unknown provider.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustPolicy {
    trusted: BTreeMap<[u8; 32], u32>,
    distrusted: BTreeSet<[u8; 32]>,
    /// Attester keys whose signed [`ProviderAttestation`]s contribute to
    /// provider ranking, scaled by their assigned weight.
    attesters: BTreeMap<[u8; 32], u32>,
    require_trusted: bool,
    seed: [u8; 32],
}

impl TrustPolicy {
    /// A neutral policy: no provider preferred, none removed.
    pub fn new() -> Self {
        Self::default()
    }

    /// Trust `key` with `weight` (higher ranks first). Replaces an earlier
    /// weight for the key and lifts an earlier [`Self::distrust`] of it.
    pub fn trust(mut self, key: [u8; 32], weight: u32) -> Self {
        self.distrusted.remove(&key);
        self.trusted.insert(key, weight);
        self
    }

    /// Never use `key`: its providers are removed. Replaces an earlier
    /// [`Self::trust`] of it.
    pub fn distrust(mut self, key: [u8; 32]) -> Self {
        self.trusted.remove(&key);
        self.distrusted.insert(key);
        self
    }

    /// Whether providers the policy does not trust are removed.
    pub fn require_trusted(mut self, yes: bool) -> Self {
        self.require_trusted = yes;
        self
    }

    /// The seed of the tie-break order. See the type's note on choosing one.
    pub fn with_seed(mut self, seed: [u8; 32]) -> Self {
        self.seed = seed;
        self
    }

    /// Trust `attester` to vouch for or warn against providers via signed
    /// [`ProviderAttestation`]s, scaling its score by `weight`.
    pub fn trust_attester(mut self, attester: [u8; 32], weight: u32) -> Self {
        self.attesters.insert(attester, weight);
        self
    }

    /// Apply the policy to `providers`.
    pub fn rank(&self, providers: Vec<NameRecord>) -> Vec<NameRecord> {
        self.rank_with_attestations(providers, "", &[], 0)
    }

    /// Apply the policy to `providers`, incorporating verified, unexpired
    /// [`ProviderAttestation`]s signed by attesters registered via
    /// [`Self::trust_attester`] (untrusted attesters have zero effect;
    /// distrusted providers are always removed).
    pub fn rank_with_attestations(
        &self,
        providers: Vec<NameRecord>,
        capability: &str,
        attestations: &[ProviderAttestation],
        now_secs: u64,
    ) -> Vec<NameRecord> {
        // Accumulate verified attestation scores per provider inception key.
        let mut att_scores: BTreeMap<[u8; 32], i64> = BTreeMap::new();
        if !self.attesters.is_empty() && !attestations.is_empty() {
            for att in attestations {
                let Some(&weight) = self.attesters.get(&att.attester) else {
                    continue;
                };
                if !capability.is_empty() && !att.capability.eq_ignore_ascii_case(capability) {
                    continue;
                }
                if att.verify_at(now_secs).is_err() {
                    continue;
                }
                if let Some(&provider_key) = att.provider.public_key() {
                    let delta = i64::from(weight).saturating_mul(i64::from(att.score));
                    let entry = att_scores.entry(provider_key).or_insert(0);
                    *entry = entry.saturating_add(delta);
                }
            }
        }

        let mut kept: Vec<(Option<i64>, [u8; 32], NameRecord)> = Vec::new();
        for record in providers {
            let key = record.name.public_key().copied();
            if key.is_some_and(|k| self.distrusted.contains(&k)) {
                continue;
            }
            let direct = key
                .and_then(|k| self.trusted.get(&k).copied())
                .map(i64::from);
            let attested = key.and_then(|k| att_scores.get(&k).copied());
            let effective = match (direct, attested) {
                (Some(d), Some(a)) => Some(d.saturating_add(a)),
                (Some(d), None) => Some(d),
                (None, Some(a)) => Some(a),
                (None, None) => None,
            };
            if self.require_trusted && effective.is_none() {
                continue;
            }
            let identity = match key {
                Some(k) => k.to_vec(),
                None => record.name.to_string().into_bytes(),
            };
            kept.push((effective, self.tie_break(&identity), record));
        }
        // `Some(score)` orders above `None`, so unknown providers come last.
        kept.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.name.to_string().cmp(&b.2.name.to_string()))
        });
        kept.into_iter().map(|(_, _, record)| record).collect()
    }

    fn tie_break(&self, identity: &[u8]) -> [u8; 32] {
        let mut input = Vec::with_capacity(32 + identity.len());
        input.extend_from_slice(&self.seed);
        input.extend_from_slice(identity);
        content_hash(&input)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AgentClient<S> {
    /// [`Self::find_providers`] ranked by the caller's [`TrustPolicy`].
    ///
    /// The node is asked without a limit, so its endpoint-count ordering cannot
    /// cut the list before the policy sees it (the node's own bound on an
    /// answer still applies). Each record returned by the node is checked here:
    /// it must be unexpired, advertise `capability`, and verify under the key
    /// in its name; the rest are dropped, because a key is only evidence when
    /// the signature holds. A record that claims a key rotation cannot be
    /// judged without the name's log and is dropped too. The policy then
    /// removes and orders the remainder, and `limit` keeps the first `limit`
    /// after ranking.
    pub async fn find_providers_ranked(
        &mut self,
        capability: &str,
        policy: &TrustPolicy,
        limit: Option<usize>,
    ) -> Result<Vec<NameRecord>> {
        let body = self.find_providers(capability, None).await?;
        let records: Vec<NameRecord> = serde_json::from_value(body["providers"].clone())
            .context("provider answer carries no provider list")?;
        let logs: HashMap<String, SuccessionLog> = body
            .get("logs")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let verified: Vec<NameRecord> = records
            .into_iter()
            .filter(|r| {
                !r.is_expired(now)
                    && r.capabilities
                        .iter()
                        .any(|c| c.eq_ignore_ascii_case(capability))
                    && authorise(r, logs.get(&r.name.to_string())).is_ok()
            })
            .collect();
        let mut ranked = policy.rank(verified);
        if let Some(n) = limit {
            ranked.truncate(n);
        }
        Ok(ranked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spine_name::{Endpoint, SpineUri};

    fn provider(seed: u8, endpoints: usize) -> NameRecord {
        let mut record = NameRecord::new(SpineUri::did([seed; 32]), 1, 1_700_000_000).unwrap();
        for i in 0..endpoints {
            record = record.with_endpoint(Endpoint::new("tcp", format!("10.0.0.{seed}:{i}")));
        }
        record
    }

    fn keys(ranked: &[NameRecord]) -> Vec<u8> {
        ranked
            .iter()
            .map(|r| r.name.public_key().unwrap()[0])
            .collect()
    }

    #[test]
    fn empty_input_is_empty() {
        assert!(TrustPolicy::new().rank(Vec::new()).is_empty());
        assert!(TrustPolicy::new()
            .require_trusted(true)
            .rank(Vec::new())
            .is_empty());
    }

    #[test]
    fn a_neutral_policy_removes_nothing() {
        let ranked = TrustPolicy::new().rank(vec![provider(1, 0), provider(2, 5), provider(3, 1)]);
        let mut got = keys(&ranked);
        got.sort_unstable();
        assert_eq!(got, vec![1, 2, 3]);
    }

    #[test]
    fn distrust_removes() {
        let policy = TrustPolicy::new().distrust([2; 32]);
        let ranked = policy.rank(vec![provider(1, 1), provider(2, 9), provider(3, 1)]);
        assert!(!keys(&ranked).contains(&2));
        assert_eq!(ranked.len(), 2);
        // Distrust wins over an earlier trust, and trust over an earlier distrust.
        let policy = TrustPolicy::new().trust([2; 32], 9).distrust([2; 32]);
        assert_eq!(policy.rank(vec![provider(2, 1)]).len(), 0);
        let policy = TrustPolicy::new().distrust([2; 32]).trust([2; 32], 9);
        assert_eq!(policy.rank(vec![provider(2, 1)]).len(), 1);
    }

    #[test]
    fn require_trusted_drops_unknown_providers() {
        let policy = TrustPolicy::new().trust([3; 32], 1).require_trusted(true);
        let ranked = policy.rank(vec![provider(1, 1), provider(3, 0), provider(2, 4)]);
        assert_eq!(keys(&ranked), vec![3]);
        let open = TrustPolicy::new().trust([3; 32], 1);
        assert_eq!(open.rank(vec![provider(1, 1), provider(3, 0)]).len(), 2);
    }

    #[test]
    fn weights_order_and_trusted_precede_unknown() {
        let policy = TrustPolicy::new()
            .trust([4; 32], 10)
            .trust([5; 32], 50)
            .trust([6; 32], 0);
        let ranked = policy.rank(vec![
            provider(1, 3),
            provider(4, 0),
            provider(6, 0),
            provider(5, 0),
            provider(2, 7),
        ]);
        let got = keys(&ranked);
        assert_eq!(&got[..3], &[5, 4, 6]);
        assert_eq!(got.len(), 5);
    }

    #[test]
    fn a_thousand_declared_endpoints_buy_nothing() {
        let loud = provider(1, 1_000);
        let quiet = provider(2, 1);
        let favoured = TrustPolicy::new().trust([2; 32], 1);
        assert_eq!(
            keys(&favoured.rank(vec![loud.clone(), quiet.clone()])),
            vec![2, 1]
        );
        // With no preference the order is the seed's, whichever way the input
        // came and however many endpoints each declares.
        let policy = TrustPolicy::new();
        let one = keys(&policy.rank(vec![loud.clone(), quiet.clone()]));
        let other = keys(&policy.rank(vec![quiet, loud]));
        assert_eq!(one, other);
    }

    #[test]
    fn the_tie_break_is_stable_for_a_seed_and_changes_with_it() {
        let input: Vec<NameRecord> = (1..=16).map(|s| provider(s, 0)).collect();
        let zero = TrustPolicy::new();
        assert_eq!(
            keys(&zero.rank(input.clone())),
            keys(&zero.rank(input.clone()))
        );
        let mut reversed = input.clone();
        reversed.reverse();
        assert_eq!(keys(&zero.rank(input.clone())), keys(&zero.rank(reversed)));
        let other = TrustPolicy::new().with_seed([9; 32]);
        assert_ne!(keys(&zero.rank(input.clone())), keys(&other.rank(input)));
    }

    #[test]
    fn provider_attestations_influence_ranking_only_for_trusted_attesters() {
        use spine_protocol::identify::SigningKey;
        let trusted_attester = SigningKey::from_bytes(&[0x41; 32]);
        let untrusted_attester = SigningKey::from_bytes(&[0x42; 32]);

        let p1 = provider(1, 0);
        let p2 = provider(2, 0);
        let p3 = provider(3, 0);

        // Trusted attester boosts p2 (+80) and warns against p1 (-50).
        let a_boost = ProviderAttestation::issue(
            &trusted_attester,
            p2.name.clone(),
            "web.search",
            80,
            1_000,
            3_600,
            None,
        )
        .unwrap();
        let a_warn = ProviderAttestation::issue(
            &trusted_attester,
            p1.name.clone(),
            "web.search",
            -50,
            1_000,
            3_600,
            None,
        )
        .unwrap();
        // Untrusted attester tries to boost p1 (+100) — must have zero effect.
        let a_spam = ProviderAttestation::issue(
            &untrusted_attester,
            p1.name.clone(),
            "web.search",
            100,
            1_000,
            3_600,
            None,
        )
        .unwrap();

        let policy = TrustPolicy::new()
            .trust_attester(trusted_attester.verifying_key().to_bytes(), 1)
            .distrust([3; 32]);
        let ranked = policy.rank_with_attestations(
            vec![p1, p2, p3],
            "web.search",
            &[a_boost, a_warn, a_spam],
            1_500,
        );
        assert_eq!(keys(&ranked), vec![2, 1]);
    }
}
