//! Privileged helper protocol framing, independent request validator, and caller authorization.

pub mod authorization;
pub mod client;
pub mod framing;
pub mod validator;

pub use authorization::{constant_time_eq, generate_session_token, verify_session_token};
pub use client::{resolve_colocated_helper_binary, OutOfProcessHelperClient, HELPER_TOKEN_ENV_VAR};
pub use framing::{
    decode_frame, encode_frame, read_request, read_response, write_request, write_response,
    MAX_FRAME_SIZE,
};
pub use validator::{RequestValidator, ALLOWED_SERVICES};
