use jsonwebtoken::{Algorithm, Validation};
const DEVICE_HEADER: &str = r#"{"alg":"EdDSA","typ":"JWT"}"#;
fn v() -> Validation { Validation::new(Algorithm::ES256) }
// jwt payload is wrapped with AES256 before signing
const ENC: &str = "AES256";
