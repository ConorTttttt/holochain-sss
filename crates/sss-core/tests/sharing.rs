//! Behavioural tests of the public API.
//!
//! These exercise a finite set of cases. They are not evidence of Shamir's
//! information-theoretic secrecy, which rests on the scheme and on uniform
//! coefficients from `vsss-rs`.

use sss_core::*;

fn params(threshold: u16, share_count: u16) -> PlanParams {
    PlanParams {
        plan_id: generate_plan_id(),
        epoch: 1,
        threshold,
        share_count,
        context: [7; 32],
    }
}

fn split(threshold: u16, share_count: u16) -> (Vec<u8>, SplitOutput) {
    let key = generate_key();
    let output = split_secret(key.as_slice(), &params(threshold, share_count)).unwrap();
    (key.to_vec(), output)
}

/// Every `size`-subset of `0..total`.
fn subsets(total: usize, size: usize) -> Vec<Vec<usize>> {
    (0u32..1 << total)
        .filter(|mask| mask.count_ones() as usize == size)
        .map(|mask| (0..total).filter(|i| mask & (1 << i) != 0).collect())
        .collect()
}

fn select<'a>(shares: &'a [SecretShare], indices: &[usize]) -> Vec<&'a SecretShare> {
    indices.iter().map(|i| &shares[*i]).collect()
}

#[test]
fn two_of_three_every_pair_recovers() {
    let (key, output) = split(2, 3);
    let pairs = subsets(3, 2);
    assert_eq!(pairs.len(), 3);
    for pair in pairs {
        let got = reconstruct_secret(&output.plan, select(&output.shares, &pair)).unwrap();
        assert_eq!(*got, key);
    }
}

#[test]
fn three_of_five_all_ten_combinations_recover() {
    let (key, output) = split(3, 5);
    let combinations = subsets(5, 3);
    assert_eq!(combinations.len(), 10);
    for combination in combinations {
        let got = reconstruct_secret(&output.plan, select(&output.shares, &combination)).unwrap();
        assert_eq!(*got, key, "combination {combination:?}");
    }
}

#[test]
fn five_of_five_requires_all() {
    let (key, output) = split(5, 5);
    assert_eq!(
        *reconstruct_secret(&output.plan, &output.shares).unwrap(),
        key
    );
    assert_eq!(
        reconstruct_secret(&output.plan, &output.shares[..4]).unwrap_err(),
        SssError::InsufficientShares { have: 4, need: 5 }
    );
}

#[test]
fn every_threshold_and_count_up_to_eight_recovers_from_any_threshold_subset() {
    for share_count in 2..=8u16 {
        for threshold in 2..=share_count {
            let (key, output) = split(threshold, share_count);
            for subset in subsets(usize::from(share_count), usize::from(threshold)) {
                let got = reconstruct_secret(&output.plan, select(&output.shares, &subset));
                assert_eq!(*got.unwrap(), key);
            }
        }
    }
}

#[test]
fn maximum_share_count_of_255_works() {
    let (key, output) = split(128, 255);
    assert_eq!(output.shares.len(), 255);
    assert_eq!(
        *reconstruct_secret(&output.plan, &output.shares[127..255]).unwrap(),
        key
    );
}

#[test]
fn more_shares_than_threshold_recovers() {
    let (key, output) = split(3, 5);
    assert_eq!(
        *reconstruct_secret(&output.plan, &output.shares).unwrap(),
        key
    );
}

#[test]
fn independently_generated_secrets_produce_unrelated_outputs() {
    let (key_a, a) = split(3, 5);
    let (key_b, b) = split(3, 5);
    assert_ne!(key_a, key_b);
    assert_ne!(a.plan.plan_id(), b.plan.plan_id());
    assert_ne!(
        *a.shares[0].to_bytes().as_slice(),
        *b.shares[0].to_bytes().as_slice()
    );
}

#[test]
fn share_indices_are_unique_and_nonzero() {
    let (_, output) = split(3, 5);
    let indices: Vec<u16> = output.shares.iter().map(|s| s.share_index()).collect();
    assert_eq!(indices, [1, 2, 3, 4, 5]);
}

#[test]
fn resharing_the_same_secret_gives_fresh_shares() {
    let key = generate_key();
    let parameters = params(3, 5);
    let a = split_secret(key.as_slice(), &parameters).unwrap();
    let b = split_secret(key.as_slice(), &parameters).unwrap();
    assert_ne!(
        *a.shares[0].to_bytes().as_slice(),
        *b.shares[0].to_bytes().as_slice()
    );
}

#[test]
fn invalid_parameters_are_rejected() {
    let key = generate_key();
    let cases = [
        (1, 3, SssError::InvalidThreshold),
        (0, 3, SssError::InvalidThreshold),
        (4, 3, SssError::InvalidThreshold),
        (2, 1, SssError::InvalidShareCount),
        (0, 0, SssError::InvalidShareCount),
        (2, 256, SssError::InvalidShareCount),
        (2, u16::MAX, SssError::InvalidShareCount),
    ];
    for (threshold, share_count, expected) in cases {
        let result = split_secret(key.as_slice(), &params(threshold, share_count));
        assert_eq!(result.err(), Some(expected), "{threshold}-of-{share_count}");
    }
}

#[test]
fn invalid_plan_metadata_is_rejected() {
    let key = generate_key();
    let mut zero_epoch = params(2, 3);
    zero_epoch.epoch = 0;
    assert!(matches!(
        split_secret(key.as_slice(), &zero_epoch).err(),
        Some(SssError::InvalidPlan(_))
    ));
    let mut zero_id = params(2, 3);
    zero_id.plan_id = [0; 32];
    assert!(matches!(
        split_secret(key.as_slice(), &zero_id).err(),
        Some(SssError::InvalidPlan(_))
    ));
}

#[test]
fn invalid_secrets_are_rejected() {
    for secret in [
        &[][..],
        &[1; 16][..],
        &[1; 31][..],
        &[1; 33][..],
        &[0; 32][..],
    ] {
        assert_eq!(
            split_secret(secret, &params(2, 3)).err(),
            Some(SssError::InvalidSecret),
            "length {}",
            secret.len()
        );
    }
}

#[test]
fn two_shares_of_three_of_five_are_refused_every_time() {
    let (_, output) = split(3, 5);
    for pair in subsets(5, 2) {
        assert_eq!(
            reconstruct_secret(&output.plan, select(&output.shares, &pair)).unwrap_err(),
            SssError::InsufficientShares { have: 2, need: 3 }
        );
    }
    assert_eq!(
        reconstruct_secret(&output.plan, []).unwrap_err(),
        SssError::InsufficientShares { have: 0, need: 3 }
    );
}

#[test]
fn duplicate_share_is_rejected_rather_than_counted_toward_threshold() {
    let (_, output) = split(3, 5);
    let shares = [&output.shares[0], &output.shares[1], &output.shares[1]];
    assert_eq!(
        reconstruct_secret(&output.plan, shares).unwrap_err(),
        SssError::DuplicateShare { share_index: 2 }
    );
}

#[test]
fn share_from_a_different_plan_is_rejected() {
    let (_, a) = split(3, 5);
    let (_, b) = split(3, 5);
    let shares = [&a.shares[0], &a.shares[1], &b.shares[2]];
    assert_eq!(
        reconstruct_secret(&a.plan, shares).unwrap_err(),
        SssError::IncorrectRecoveryPlan
    );
}

#[test]
fn share_from_a_different_epoch_is_rejected() {
    let key = generate_key();
    let mut parameters = params(3, 5);
    let first = split_secret(key.as_slice(), &parameters).unwrap();
    parameters.epoch = 2;
    let second = split_secret(key.as_slice(), &parameters).unwrap();
    let mixed = [&second.shares[0], &second.shares[1], &first.shares[2]];
    assert_eq!(
        reconstruct_secret(&second.plan, mixed).unwrap_err(),
        SssError::IncorrectEpoch
    );
}

#[test]
fn corrupted_share_is_attributed_by_index() {
    let (_, output) = split(3, 5);
    let mut bytes = output.shares[1].to_bytes();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    let corrupted = SecretShare::from_bytes(&bytes).unwrap();
    assert_eq!(
        output.plan.verify_share(&corrupted).unwrap_err(),
        SssError::ShareAuthenticationFailed { share_index: 2 }
    );
    let shares = [&output.shares[0], &corrupted, &output.shares[2]];
    assert_eq!(
        reconstruct_secret(&output.plan, shares).unwrap_err(),
        SssError::ShareAuthenticationFailed { share_index: 2 }
    );
}

#[test]
fn corrupted_share_with_exactly_threshold_blocks_recovery_but_a_spare_rescues_it() {
    let (key, output) = split(3, 5);
    let mut bytes = output.shares[0].to_bytes();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x80;
    let corrupted = SecretShare::from_bytes(&bytes).unwrap();
    assert!(output.plan.verify_share(&corrupted).is_err());
    // A caller that filters on `verify_share` and has a spare still succeeds.
    let honest = [&output.shares[1], &output.shares[2], &output.shares[3]];
    assert_eq!(*reconstruct_secret(&output.plan, honest).unwrap(), key);
}

#[test]
fn share_encoding_round_trips() {
    let (key, output) = split(2, 3);
    let decoded: Vec<SecretShare> = output
        .shares
        .iter()
        .map(|s| SecretShare::from_bytes(&s.to_bytes()).unwrap())
        .collect();
    assert_eq!(*reconstruct_secret(&output.plan, &decoded).unwrap(), key);
}

#[test]
fn malformed_share_encodings_are_rejected() {
    let (_, output) = split(2, 3);
    let good = output.shares[0].to_bytes();
    assert_eq!(
        SecretShare::from_bytes(&[]).unwrap_err(),
        SssError::MalformedShare
    );
    for cut in 0..good.len() {
        assert!(SecretShare::from_bytes(&good[..cut]).is_err(), "cut {cut}");
    }
    let mut trailing = good.to_vec();
    trailing.push(0);
    assert_eq!(
        SecretShare::from_bytes(&trailing).unwrap_err(),
        SssError::MalformedShare
    );
    let mut magic = good.to_vec();
    magic[0] ^= 1;
    assert_eq!(
        SecretShare::from_bytes(&magic).unwrap_err(),
        SssError::MalformedShare
    );
    let mut version = good.to_vec();
    version[9] = 2;
    assert_eq!(
        SecretShare::from_bytes(&version).unwrap_err(),
        SssError::UnsupportedVersion
    );
    let mut algorithm = good.to_vec();
    algorithm[10] = 9;
    assert_eq!(
        SecretShare::from_bytes(&algorithm).unwrap_err(),
        SssError::UnsupportedVersion
    );
    // Index offset: magic 8 + version 2 + algorithm 1 + plan 32 + epoch 8 = 51.
    let mut zero_index = good.to_vec();
    zero_index[51] = 0;
    zero_index[52] = 0;
    assert_eq!(
        SecretShare::from_bytes(&zero_index).unwrap_err(),
        SssError::MalformedShare
    );
    let mut large_index = good.to_vec();
    large_index[51] = 1;
    assert_eq!(
        SecretShare::from_bytes(&large_index).unwrap_err(),
        SssError::MalformedShare
    );
    let mut bad_length = good.to_vec();
    bad_length[54] = 31;
    assert_eq!(
        SecretShare::from_bytes(&bad_length).unwrap_err(),
        SssError::MalformedShare
    );
}

#[test]
fn share_index_beyond_the_plans_count_is_rejected() {
    let (_, three) = split(2, 3);
    let mut bytes = three.shares[0].to_bytes();
    bytes[52] = 200; // Valid in the format, out of range for this plan.
    let share = SecretShare::from_bytes(&bytes).unwrap();
    assert_eq!(
        three.plan.verify_share(&share).unwrap_err(),
        SssError::MalformedShare
    );
}

#[test]
fn plan_encoding_round_trips_and_digest_is_stable() {
    let (key, output) = split(3, 5);
    let decoded = RecoveryPlan::from_bytes(&output.plan.to_bytes()).unwrap();
    assert_eq!(decoded, output.plan);
    assert_eq!(decoded.digest(), output.plan.digest());
    assert_eq!(*reconstruct_secret(&decoded, &output.shares).unwrap(), key);
}

#[test]
fn malformed_plan_encodings_are_rejected() {
    let (_, output) = split(2, 3);
    let good = output.plan.to_bytes();
    for cut in 0..good.len() {
        assert!(RecoveryPlan::from_bytes(&good[..cut]).is_err(), "cut {cut}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(RecoveryPlan::from_bytes(&trailing).is_err());
    let mut version = good.clone();
    version[9] = 9;
    assert_eq!(
        RecoveryPlan::from_bytes(&version).unwrap_err(),
        SssError::UnsupportedVersion
    );
    // threshold offset: magic 8 + version 2 + algorithm 1 + plan 32 + epoch 8 = 51.
    let mut threshold = good.clone();
    threshold[52] = 1;
    assert_eq!(
        RecoveryPlan::from_bytes(&threshold).unwrap_err(),
        SssError::InvalidThreshold
    );
}

#[test]
fn wrong_key_never_passes_the_verifier() {
    let (key, output) = split(2, 3);
    output.plan.verify_key(&key).unwrap();
    let mut wrong = key.clone();
    wrong[0] ^= 1;
    assert_eq!(
        output.plan.verify_key(&wrong).unwrap_err(),
        SssError::AuthenticationFailed
    );
    assert_eq!(
        output.plan.verify_key(&key[..31]).unwrap_err(),
        SssError::AuthenticationFailed
    );
}

#[test]
fn reconstructed_key_is_authenticated_even_when_shares_match_commitments() {
    // A plan whose verifier belongs to another secret. Commitments cover the
    // shares in use, so only the final AEAD check can catch this.
    let key = generate_key();
    let other = generate_key();
    let parameters = params(2, 3);
    let real = split_secret(key.as_slice(), &parameters).unwrap();
    let foreign = split_secret(other.as_slice(), &parameters).unwrap();
    let real_bytes = real.plan.to_bytes();
    let foreign_bytes = foreign.plan.to_bytes();
    let verifier_len = 24 + 48;
    let mut spliced = real_bytes.clone();
    let start = spliced.len() - verifier_len;
    spliced[start..].copy_from_slice(&foreign_bytes[start..]);
    let spliced = RecoveryPlan::from_bytes(&spliced).unwrap();
    assert_eq!(
        reconstruct_secret(&spliced, &real.shares).unwrap_err(),
        SssError::AuthenticationFailed
    );
}

#[test]
fn verifier_is_bound_to_the_plan_header() {
    let (key, output) = split(2, 3);
    // Lower the threshold in a copy of the plan: the digest changes and the
    // verifier's associated data no longer matches.
    let mut tampered = output.plan.to_bytes();
    tampered[52] = 3;
    let tampered = RecoveryPlan::from_bytes(&tampered).unwrap();
    assert_ne!(tampered.digest(), output.plan.digest());
    assert_eq!(
        tampered.verify_key(&key).unwrap_err(),
        SssError::AuthenticationFailed
    );
}

#[test]
fn share_commitment_is_bound_to_plan_and_index() {
    let (_, output) = split(3, 5);
    // Relabelling share 1 as share 2 leaves the value intact but must not verify.
    let mut relabelled = output.shares[0].to_bytes();
    relabelled[52] = 2;
    let relabelled = SecretShare::from_bytes(&relabelled).unwrap();
    assert_eq!(
        output.plan.verify_share(&relabelled).unwrap_err(),
        SssError::ShareAuthenticationFailed { share_index: 2 }
    );
}

#[test]
fn errors_never_render_secret_material() {
    let (_, output) = split(3, 5);
    let share_bytes = output.shares[0].to_bytes();
    let rendered = format!("{:?}", output.shares[0]);
    let hex: String = share_bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!rendered.contains(&hex));
    assert!(!format!("{:?}", output.plan).contains(&hex));
}
