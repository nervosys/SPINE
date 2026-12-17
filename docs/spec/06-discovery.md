# SPINE Layer 6: Discovery

Status: **normative (Stage 10, provisional — the owner's to overturn)**.

## 1. Scope

Layer 6 governs how agents discover capability providers across the `spine://`
namespace without central search registries and rank candidates solely under
the caller's own trust policy.

## 2. Provider Lookup & Rotated-Key Succession Logs (P83, provisional)

- `BrowserCommand::FindProviders { capability, limit }` (`src/spine-core/src/main.rs`)
  aggregates local and mesh capability providers, orders them deterministically
  by canonical name (never by self-declared endpoint count or timestamps), and
  returns:
  - `capability`: requested term
  - `providers`: verified `NameRecord` list
  - `logs`: map from canonical provider name to non-empty `SuccessionLog` for
    any returned provider that has rotated keys
  - `count`: number of returned providers
- `AgentClient::find_providers_ranked` (`src/spine-agent/src/trust.rs`) verifies
  every returned provider record against its accompanying succession log via
  `authorise(record, logs.get(&name))`, retaining valid rotated-key providers
  and dropping expired, forged, retired, or compromised ones.

## 3. Signed Provider Attestations & Client Trust Policy (P84, provisional)

- Domain separator: `PROVIDER_ATTESTATION_DOMAIN = b"spine/provider-attestation/v1\x00"`
  (registered in `src/spine-core/tests/domains.rs`).
- `ProviderAttestation` (`src/spine-name/src/attestation.rs`) is an Ed25519-signed
  statement binding an `attester` public key, a `provider` (`did:` URI), a
  `capability` term (`1..=128` bytes), a bounded score (`-100..=100`), a bounded
  validity window (`issued_at`, `expires_at`, maximum 30 days), and an optional
  note (`<= 512` bytes).
- Attestations sit strictly outside Layer 2 name verification. Callers opt in to
  specific attester keys via `TrustPolicy::trust_attester(key, weight)` and
  `TrustPolicy::rank_with_attestations`. Untrusted attesters have zero effect;
  distrusted providers (`TrustPolicy::distrust`) are always removed regardless
  of attestations.

## 4. Capability Admission Cost & Trusted Vouchers (P85, provisional)

- When `namespace.capability_admission_bits > 0`, `admit_publication`
  (`src/spine-core/src/main.rs`) returns `ERR_RECORD_REJECTED` with structured
  `details: { "required_bits": <u8>, "reason": "<label>" }` so callers learn the
  exact Argon2id proof-of-work difficulty without guessing.
- `AdmissionPolicy::with_voucher_exemptions` (`src/spine-name/src/admission.rs`)
  allows an operator to exempt explicitly vouched publisher keys from PoW
  stamps; the default set is empty.
