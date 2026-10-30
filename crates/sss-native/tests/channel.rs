//! Sealed-channel security properties.

use sss_native::channel::{validate_public_key, ChannelKey};
use sss_native::protocol::{
    AgentId, MessageContext, MessageKind, ID_LEN, MAX_CIPHERTEXT, PROTOCOL_VERSION,
};
use sss_native::Error;

fn context() -> MessageContext {
    MessageContext {
        protocol_version: PROTOCOL_VERSION,
        kind: MessageKind::ShareDelivery,
        plan_id: [1; 32],
        epoch: 1,
        sequence: 1,
        request_id: [0; 32],
        sender: AgentId::new([2; ID_LEN]),
        recipient: AgentId::new([3; ID_LEN]),
    }
}

#[test]
fn round_trip_preserves_context_and_payload() {
    let (alice, bob) = (ChannelKey::generate(), ChannelKey::generate());
    let packet = alice.seal(&context(), b"share", &bob.public_key()).unwrap();
    let (opened, payload) = bob.open(&alice.public_key(), &packet).unwrap();
    assert_eq!(opened, context());
    assert_eq!(payload.as_slice(), b"share");
}

#[test]
fn nonces_are_fresh() {
    let (alice, bob) = (ChannelKey::generate(), ChannelKey::generate());
    let first = alice.seal(&context(), b"share", &bob.public_key()).unwrap();
    let second = alice.seal(&context(), b"share", &bob.public_key()).unwrap();
    assert_ne!(first.nonce, second.nonce);
    assert_ne!(first.ciphertext, second.ciphertext);
}

#[test]
fn plaintext_does_not_appear_in_the_packet() {
    let (alice, bob) = (ChannelKey::generate(), ChannelKey::generate());
    let marker = [0xabu8; 32];
    let packet = alice.seal(&context(), &marker, &bob.public_key()).unwrap();
    assert!(!packet.ciphertext.windows(32).any(|window| window == marker));
}

#[test]
fn tampered_ciphertext_nonce_and_keys_fail() {
    let (alice, bob) = (ChannelKey::generate(), ChannelKey::generate());
    let packet = alice.seal(&context(), b"share", &bob.public_key()).unwrap();

    for position in [0, packet.ciphertext.len() / 2, packet.ciphertext.len() - 1] {
        let mut tampered = packet.clone();
        tampered.ciphertext[position] ^= 1;
        assert!(matches!(
            bob.open(&alice.public_key(), &tampered),
            Err(Error::Crypto)
        ));
    }
    let mut nonce = packet.clone();
    nonce.nonce[0] ^= 1;
    assert!(matches!(
        bob.open(&alice.public_key(), &nonce),
        Err(Error::Crypto)
    ));
}

#[test]
fn wrong_recipient_cannot_open() {
    let (alice, bob, carol) = (
        ChannelKey::generate(),
        ChannelKey::generate(),
        ChannelKey::generate(),
    );
    let packet = alice.seal(&context(), b"share", &bob.public_key()).unwrap();
    assert!(matches!(
        carol.open(&alice.public_key(), &packet),
        Err(Error::WrongRecipient)
    ));
    let mut relabelled = packet;
    relabelled.recipient_key = carol.public_key();
    assert!(matches!(
        carol.open(&alice.public_key(), &relabelled),
        Err(Error::Crypto)
    ));
}

#[test]
fn forged_sender_key_fails() {
    let (alice, bob, mallory) = (
        ChannelKey::generate(),
        ChannelKey::generate(),
        ChannelKey::generate(),
    );
    let genuine = mallory
        .seal(&context(), b"share", &bob.public_key())
        .unwrap();

    // Mallory's packet, opened under the pinned key the caller actually trusts.
    assert!(matches!(
        bob.open(&alice.public_key(), &genuine),
        Err(Error::UntrustedSenderKey)
    ));

    // The packet's own field relabelled to match. The MAC still fails.
    let mut relabelled = genuine;
    relabelled.sender_key = alice.public_key();
    assert!(matches!(
        bob.open(&alice.public_key(), &relabelled),
        Err(Error::Crypto)
    ));
}

#[test]
fn weak_public_keys_are_rejected() {
    let alice = ChannelKey::generate();
    // The low-order points of Curve25519, from the libsodium blocklist.
    let order_one = [0u8; 32];
    let mut order_one_alt = [0u8; 32];
    order_one_alt[0] = 1;
    let order_eight: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];
    for key in [order_one, order_one_alt, order_eight] {
        assert!(matches!(
            validate_public_key(&key),
            Err(Error::WeakPublicKey)
        ));
        assert!(matches!(
            alice.seal(&context(), b"share", &key),
            Err(Error::WeakPublicKey)
        ));
    }
    assert!(validate_public_key(&alice.public_key()).is_ok());
}

#[test]
fn oversized_payload_is_refused_before_encryption() {
    let (alice, bob) = (ChannelKey::generate(), ChannelKey::generate());
    let payload = vec![0u8; MAX_CIPHERTEXT];
    assert!(matches!(
        alice.seal(&context(), &payload, &bob.public_key()),
        Err(Error::Crypto)
    ));
}

#[test]
fn malformed_packets_are_refused() {
    let (alice, bob) = (ChannelKey::generate(), ChannelKey::generate());
    let packet = alice.seal(&context(), b"share", &bob.public_key()).unwrap();
    let mut version = packet.clone();
    version.version = 2;
    assert!(bob.open(&alice.public_key(), &version).is_err());
    let mut short = packet.clone();
    short.ciphertext.truncate(15);
    assert!(bob.open(&alice.public_key(), &short).is_err());
    let mut long = packet;
    long.ciphertext.resize(MAX_CIPHERTEXT + 1, 0);
    assert!(bob.open(&alice.public_key(), &long).is_err());
}

#[test]
fn secret_key_survives_a_storage_round_trip() {
    let key = ChannelKey::generate();
    let restored = ChannelKey::from_secret_bytes(&key.to_secret_bytes()).unwrap();
    assert_eq!(restored.public_key(), key.public_key());
    assert!(ChannelKey::from_secret_bytes(&[0; 32]).is_err());
}
