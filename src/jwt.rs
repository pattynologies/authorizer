use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtError {
    UnexpectedAlgorithm,
    EmptySubject,
    VerificationFailed,
}

#[derive(Debug, Deserialize)]
struct Claims {
    sub: String,
}

pub fn verify_subject(
    token: &str,
    trusted_jwks: &JwkSet,
    expected_issuer: &str,
    expected_audience: &str,
) -> Result<String, JwtError> {
    let header = decode_header(token).map_err(|_| JwtError::VerificationFailed)?;
    if header.alg != Algorithm::EdDSA {
        return Err(JwtError::UnexpectedAlgorithm);
    }

    let kid = header.kid.ok_or(JwtError::VerificationFailed)?;
    let jwk = trusted_jwks
        .find(&kid)
        .ok_or(JwtError::VerificationFailed)?;
    let key = DecodingKey::from_jwk(jwk).map_err(|_| JwtError::VerificationFailed)?;

    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[expected_issuer]);
    validation.set_audience(&[expected_audience]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.validate_nbf = true;
    validation.leeway = 30;

    let claims = decode::<Claims>(token, &key, &validation)
        .map_err(|_| JwtError::VerificationFailed)?
        .claims;

    if claims.sub.is_empty() {
        return Err(JwtError::EmptySubject);
    }

    Ok(claims.sub)
}
