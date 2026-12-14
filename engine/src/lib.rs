#![forbid(unsafe_code)]
#![deny(
    clippy::float_arithmetic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

pub mod canon;
pub mod cert;
pub mod deal;
pub mod mechanism;

pub use sha2;
pub use zeroize;

pub use canon::{CanonError, CanonField, CanonValue};
pub use cert::{
    external_mu, pubkey_from_seed, pubkey_from_spki, sign_dev, unsigned_cert, verify_cert,
    verify_raw, with_cert_id, with_signature, SPKI_HEADER,
};
pub use deal::{Deal, Party, State, TickAction};
pub use mechanism::{
    commitment, compute, decode_salt, flip_entropy, validate_input, validate_params,
    validate_parties, ComputeParty, EngineError, Mechanism, PartySpec, MAX_BID,
};
