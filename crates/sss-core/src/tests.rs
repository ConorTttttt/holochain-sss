use super::*;
use rand_core::{Infallible, TryCryptoRng, TryRng};
use subtle::ConstantTimeEq;

fn params(threshold: u16, share_count: u16) -> PlanParams {
    PlanParams {
        plan_id: generate_plan_id(),
        epoch: 1,
        threshold,
        share_count,
        context: [9; 32],
    }
}

/// An RNG that always returns the same byte, which is only legitimate here.
struct FixedRng(u8);
impl TryRng for FixedRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_ne_bytes([self.0; 4]))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_ne_bytes([self.0; 8]))
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        dest.fill(self.0);
        Ok(())
    }
}
impl TryCryptoRng for FixedRng {}

#[test]
fn commitment_uses_all_bytes_of_share() {
    let output = split_secret(&*generate_key(), &params(2, 3)).unwrap();
    let mut bytes = output.shares[0].to_bytes();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let tampered = SecretShare::from_bytes(&bytes).unwrap();
    assert!(!bool::from(
        tampered.commitment().ct_eq(&output.shares[0].commitment())
    ));
}

#[test]
fn constant_coefficient_is_the_secret_and_rng_is_consumed() {
    // With a fixed RNG the output is reproducible; a reconstruction proves that
    // `split_secret_with_rng` routes the supplied RNG into the polynomial.
    let secret = [0x5a; 32];
    let parameters = params(3, 5);
    let first = split_secret_with_rng(&secret, &parameters, UnwrapErr(FixedRng(7))).unwrap();
    let second = split_secret_with_rng(&secret, &parameters, UnwrapErr(FixedRng(7))).unwrap();
    for (a, b) in first.shares.iter().zip(&second.shares) {
        assert_eq!(a.data(), b.data());
    }
    let third = split_secret_with_rng(&secret, &parameters, UnwrapErr(FixedRng(8))).unwrap();
    // Compare at x = 2. A constant-byte RNG makes both coefficients equal, and
    // at x = 1 equal coefficients cancel in GF(2^8), leaving y equal to the secret
    // for every such RNG. That is an artifact of this RNG, not of the scheme.
    assert_ne!(first.shares[1].data(), third.shares[1].data());
    assert_eq!(
        *reconstruct_secret(&first.plan, &first.shares).unwrap(),
        secret
    );
}

#[test]
fn share_debug_output_is_redacted() {
    let output = split_secret(&*generate_key(), &params(2, 2)).unwrap();
    let rendered = format!("{:?}", output.shares[0]);
    assert!(rendered.contains("redacted"));
    assert!(!rendered.contains("data: ["));
}

#[test]
fn a_valid_tag_over_the_wrong_constant_is_refused() {
    // The tag verifies, so only the comparison with the constant can catch this.
    // That comparison is what makes the verifier key-committing.
    let key = generate_key();
    let output = split_secret(key.as_slice(), &params(2, 3)).unwrap();
    let plan = output.plan.with_wrong_constant(key.as_slice());
    assert_eq!(
        plan.verify_key(key.as_slice()).unwrap_err(),
        SssError::AuthenticationFailed
    );
}
