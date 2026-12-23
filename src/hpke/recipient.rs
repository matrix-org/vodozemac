// Copyright 2026 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use cipher::{Array, common::Generate};
use hpke::{Deserializable as _, Serializable, aead::AeadCtxR, kem::X25519HkdfSha256};
use rand_core::CryptoRng;

use crate::{
    Curve25519PublicKey,
    hpke::{
        Aead, BidirectionalCreationResult, CreateResponseContext, Error, EstablishedHpkeChannel,
        InitialMessage, InitialResponse, Kdf, Kem, MATRIX_QR_LOGIN_INFO_PREFIX, RecipientContext,
        Role, UnidirectionalHpkeChannel, response_context::AeadKeySize,
    },
};

/// The result type for the initial establishment of a unidirectional HPKE
/// channel.
#[derive(Debug)]
pub struct RecipientCreationResult {
    /// The established unidirectional HPKE recipient channel.
    pub channel: UnidirectionalRecipientChannel,
    /// The plaintext of the initial message.
    pub message: Vec<u8>,
}

/// The unestablished HPKE recipient channel.
pub struct HpkeRecipientChannel {
    /// The secret key which will be used to establish a shared secret between
    /// the recipient and sender.
    secret_key: <X25519HkdfSha256 as hpke::Kem>::PrivateKey,

    /// The matching public key, converted to our own Curve25519 type.
    public_key: Curve25519PublicKey,

    /// The application prefix which will be used as the info string to derive
    /// secrets.
    application_info_prefix: String,
}

impl std::fmt::Debug for HpkeRecipientChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpkeRecipientChannel")
            .field("our_public_key", &self.public_key)
            .field("application_info_prefix", &self.application_info_prefix)
            .finish_non_exhaustive()
    }
}

impl HpkeRecipientChannel {
    /// Create a new, random, unestablished HPKE session.
    ///
    /// This method will use the `MATRIX_QR_CODE_LOGIN` info. If you are using
    /// this for a different purpose, consider using the
    /// [`HpkeRecipientChannel::with_info()`] method.
    #[expect(
        clippy::new_without_default,
        reason = "`new()` generates fresh random keys, which a `Default` impl would hide"
    )]
    #[cfg(feature = "getrandom")]
    pub fn new() -> Self {
        Self::with_info(MATRIX_QR_LOGIN_INFO_PREFIX)
    }

    /// Create a new, random unestablished HPKE session, using provided RNG.
    pub fn new_with_rng<R: CryptoRng>(rng: &mut R) -> Self {
        Self::with_info_and_rng(MATRIX_QR_LOGIN_INFO_PREFIX, rng)
    }

    /// Create a new, random, unestablished HPKE channel with the given
    /// application info.
    ///
    /// The application info will be used to derive the various secrets and
    /// provide domain separation.
    #[cfg(feature = "getrandom")]
    pub fn with_info(info: &str) -> Self {
        Self::with_info_and_rng(info, &mut crate::utilities::rng())
    }

    /// Create a new, random, unestablished HPKE channel with the given
    /// application info and provided RNG.
    pub fn with_info_and_rng<R: CryptoRng>(info: &str, rng: &mut R) -> Self {
        let (secret_key, public_key) = <X25519HkdfSha256 as hpke::Kem>::gen_keypair_with_rng(rng);
        let public_key = convert_public_key(public_key);

        Self { secret_key, public_key, application_info_prefix: info.to_owned() }
    }

    /// Create an [`EstablishedHpkeChannel`] from an [`InitialMessage`]
    /// encrypted by the other side.
    pub fn establish_channel(
        self,
        message: &InitialMessage,
        aad: &[u8],
    ) -> Result<RecipientCreationResult, Error> {
        let Self { secret_key, public_key, application_info_prefix } = self;
        let InitialMessage { encapsulated_key, ciphertext } = message;

        let their_public_key = *encapsulated_key;
        let our_public_key = public_key;

        let encapsulated_key = convert_encapsulated_key(encapsulated_key);

        let mut sender_context: RecipientContext = hpke::setup_receiver(
            &hpke::OpModeR::Base,
            &secret_key,
            &encapsulated_key,
            application_info_prefix.as_bytes(),
        )
        .map_err(|_| Error::Decryption)?;

        let message = sender_context.open(ciphertext, aad).map_err(|_| Error::Decryption)?;

        let channel = UnidirectionalRecipientChannel(UnidirectionalHpkeChannel {
            application_info_prefix,
            sender_context,
            their_public_key,
            our_public_key,
        });

        Ok(RecipientCreationResult { channel, message })
    }

    /// Get our [`Curve25519PublicKey`].
    ///
    /// This public key needs to be sent to the other side to be able to
    /// establish an HPKE channel.
    pub fn public_key(&self) -> Curve25519PublicKey {
        self.public_key
    }
}

// Convert our the HPKE public key type into the Curve25519PublicKey type.
//
// Underneath those types are the same but we are forced to go through the byte
// interface due to the HPKE crate not exposing methods to do direct
// conversions.
fn convert_public_key(
    public_key: <X25519HkdfSha256 as hpke::Kem>::PublicKey,
) -> Curve25519PublicKey {
    Curve25519PublicKey::from_bytes(public_key.to_bytes().0)
}

/// Same as [`convert_secret_key()`] just for the encapsulated key.
fn convert_encapsulated_key(
    public_key: &Curve25519PublicKey,
) -> <X25519HkdfSha256 as hpke::Kem>::EncappedKey {
    #[expect(clippy::expect_used, reason = "both types are 32-byte X25519 public keys")]
    <X25519HkdfSha256 as hpke::Kem>::EncappedKey::from_bytes(public_key.as_bytes())
        .expect("Converting to the HPKE EncappedKey type should never fail")
}

/// The unidirectional HPKE sender channel.
///
/// This channel is created when we open the initial message. It allows us to
/// seal the initial response at which point the channel gets transformed into a
/// fully established and bidirectional HPKE channel.
pub struct UnidirectionalRecipientChannel(UnidirectionalHpkeChannel<AeadCtxR<Aead, Kdf, Kem>>);

impl std::fmt::Debug for UnidirectionalRecipientChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnidirectionalRecipientChannel")
            .field("application_info_prefix", &self.0.application_info_prefix)
            .field("their_public_key", &self.0.their_public_key)
            .field("our_public_key", &self.0.our_public_key)
            .finish_non_exhaustive()
    }
}

impl UnidirectionalRecipientChannel {
    /// Seal the given plaintext using the associated data and this
    /// [`UnidirectionalRecipientChannel`].
    ///
    /// This method will encrypt the given plaintext for the other side of this
    /// channel and fully establish the HPKE channel, enabling bidirectional
    /// communication.
    ///
    /// # Panics
    ///
    /// If the additional associated data is too big, it has to be shorter than
    /// 2^64 bytes.
    #[cfg(feature = "getrandom")]
    pub fn establish_bidirectional_channel(
        self,
        plaintext: &[u8],
        aad: &[u8],
    ) -> BidirectionalCreationResult<InitialResponse> {
        self.establish_bidirectional_channel_with_rng(plaintext, aad, &mut crate::utilities::rng())
    }

    /// Seal the given plaintext using the associated data and this
    /// [`UnidirectionalRecipientChannel`] using provided RNG.
    pub fn establish_bidirectional_channel_with_rng<R: CryptoRng>(
        self,
        plaintext: &[u8],
        aad: &[u8],
        rng: &mut R,
    ) -> BidirectionalCreationResult<InitialResponse> {
        let Self(UnidirectionalHpkeChannel {
            sender_context,
            their_public_key,
            our_public_key,
            application_info_prefix,
        }) = self;

        // Per [MSC4388] (and the HTTP [RFC 9458] where this trick is cribbed
        // from), the length of the response nonce should be equal to
        // the AEAD key size
        //
        // [MSC4388]: https://github.com/matrix-org/matrix-spec-proposals/pull/4388
        // [RFC9458]: https://datatracker.ietf.org/doc/html/rfc9458
        let base_response_nonce = Array::<u8, AeadKeySize>::generate_from_rng(rng);

        let mut response_context = sender_context.create_response_context(
            &application_info_prefix,
            their_public_key,
            &base_response_nonce,
        );

        #[expect(
            clippy::expect_used,
            reason = "the first message sealed with a fresh context cannot overflow the sequence counter"
        )]
        let ciphertext = response_context
            .seal(plaintext, aad)
            .expect("We should be able to seal the initial response");

        let role = Role::Recipient { sender_context, response_context };
        let check_code =
            role.check_code(&application_info_prefix, our_public_key, their_public_key);

        let channel = EstablishedHpkeChannel { our_public_key, their_public_key, role, check_code };

        BidirectionalCreationResult {
            channel,
            message: InitialResponse {
                ciphertext,
                base_response_nonce: base_response_nonce.into(),
            },
        }
    }
}

#[cfg(test)]
#[cfg(feature = "getrandom")]
mod tests {
    use hpke::Kem as _;
    use insta::assert_debug_snapshot;
    use rand::{SeedableRng, rngs::StdRng};

    use super::*;
    use crate::hpke::{HpkeSenderChannel, SenderCreationResult};

    #[test]
    fn snapshot_debug() {
        let key = <X25519HkdfSha256 as hpke::Kem>::PrivateKey::from_bytes(&[0; 32]).unwrap();
        let mut bob = HpkeRecipientChannel::new();
        bob.public_key = Curve25519PublicKey::from_bytes([0; 32]);
        bob.secret_key = key;

        assert_debug_snapshot!(bob);
    }

    #[test]
    fn snapshot_debug_unidirectional_channel() {
        let mut rng = StdRng::seed_from_u64(0);

        let (secret_key, public_key) = X25519HkdfSha256::gen_keypair_with_rng(&mut rng);
        let public_key = convert_public_key(public_key);

        let alice = HpkeSenderChannel::new();
        let mut bob = HpkeRecipientChannel::new();
        bob.secret_key = secret_key;
        bob.public_key = public_key;

        assert_debug_snapshot!(bob);

        let SenderCreationResult { message, .. } = alice
            .establish_channel(bob.public_key(), b"", &[])
            .expect("We should be able to create the sender channel");

        let RecipientCreationResult { channel: mut bob, .. } =
            bob.establish_channel(&message, &[]).unwrap();

        let key = Curve25519PublicKey::from_bytes([0; 32]);

        bob.0.our_public_key = key;
        bob.0.their_public_key = key;

        assert_debug_snapshot!(bob);
    }
}
