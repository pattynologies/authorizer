use authorizer::jwt::{verify_subject, JwtError};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::SigningKey;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

const ISSUER: &str = "https://auth.example.test";
const AUDIENCE: &str = "pattynologies-admin";
const SUBJECT: &str = "authress_user_id_001";
const KID: &str = "test-key-1";

#[derive(Serialize)]
struct Claims {
    sub: String,
    iss: String,
    aud: String,
    exp: u64,
    nbf: u64,
}

struct Fixture {
    jwks: JwkSet,
    encoding_key: EncodingKey,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_secs()
}

fn fixture() -> Fixture {
    let signing_key = SigningKey::generate(&mut rand::rngs::OsRng);
    let der = signing_key.to_pkcs8_der().expect("der");
    let x = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes());
    let jwks: JwkSet = serde_json::from_value(serde_json::json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "x": x,
            "kid": KID,
            "alg": "EdDSA",
            "use": "sig"
        }]
    }))
    .expect("jwks");
    Fixture {
        jwks,
        encoding_key: EncodingKey::from_ed_der(der.as_bytes()),
    }
}

fn token(fixture: &Fixture, claims: &impl Serialize) -> String {
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(KID.into());
    encode(&header, claims, &fixture.encoding_key).expect("token")
}

fn valid_claims() -> Claims {
    let issued = now();
    Claims {
        sub: SUBJECT.into(),
        iss: ISSUER.into(),
        aud: AUDIENCE.into(),
        exp: issued + 3600,
        nbf: issued - 30,
    }
}

#[test]
fn valid_authress_jwt_yields_subject() {
    let keys = fixture();
    let jwt = token(&keys, &valid_claims());

    let subject = verify_subject(&jwt, &keys.jwks, ISSUER, AUDIENCE).expect("verified");

    assert_eq!(subject, SUBJECT);
}

#[test]
fn expired_token_fails() {
    let keys = fixture();
    let mut claims = valid_claims();
    claims.exp = now() - 120;
    claims.nbf = now() - 240;
    let jwt = token(&keys, &claims);

    assert_eq!(
        verify_subject(&jwt, &keys.jwks, ISSUER, AUDIENCE).unwrap_err(),
        JwtError::VerificationFailed
    );
}

#[test]
fn wrong_issuer_fails() {
    let keys = fixture();
    let jwt = token(&keys, &valid_claims());

    assert_eq!(
        verify_subject(&jwt, &keys.jwks, "https://other.example.test", AUDIENCE).unwrap_err(),
        JwtError::VerificationFailed
    );
}

#[test]
fn wrong_audience_fails() {
    let keys = fixture();
    let jwt = token(&keys, &valid_claims());

    assert_eq!(
        verify_subject(&jwt, &keys.jwks, ISSUER, "other-audience").unwrap_err(),
        JwtError::VerificationFailed
    );
}

#[derive(Serialize)]
struct EmptyAudClaims {
    sub: String,
    iss: String,
    aud: Vec<String>,
    exp: u64,
    nbf: u64,
}

#[test]
fn empty_expected_audience_accepts_authress_token_with_empty_aud() {
    let keys = fixture();
    let issued = now();
    let jwt = token(
        &keys,
        &EmptyAudClaims {
            sub: SUBJECT.into(),
            iss: ISSUER.into(),
            aud: vec![],
            exp: issued + 3600,
            nbf: issued - 30,
        },
    );

    let subject = verify_subject(&jwt, &keys.jwks, ISSUER, "").expect("verified");

    assert_eq!(subject, SUBJECT);
}

#[test]
fn empty_aud_fails_when_audience_is_required() {
    let keys = fixture();
    let issued = now();
    let jwt = token(
        &keys,
        &EmptyAudClaims {
            sub: SUBJECT.into(),
            iss: ISSUER.into(),
            aud: vec![],
            exp: issued + 3600,
            nbf: issued - 30,
        },
    );

    assert_eq!(
        verify_subject(&jwt, &keys.jwks, ISSUER, AUDIENCE).unwrap_err(),
        JwtError::VerificationFailed
    );
}

#[test]
fn empty_subject_fails() {
    let keys = fixture();
    let mut claims = valid_claims();
    claims.sub = String::new();
    let jwt = token(&keys, &claims);

    assert_eq!(
        verify_subject(&jwt, &keys.jwks, ISSUER, AUDIENCE).unwrap_err(),
        JwtError::EmptySubject
    );
}

#[test]
fn rs256_alg_fails() {
    let keys = fixture();
    let jwt = token(&keys, &valid_claims());
    let parts: Vec<&str> = jwt.split('.').collect();
    let header = serde_json::json!({ "alg": "RS256", "kid": KID, "typ": "JWT" });
    let encoded_header = URL_SAFE_NO_PAD.encode(header.to_string());
    let tampered = format!("{}.{}.{}", encoded_header, parts[1], parts[2]);

    assert_eq!(
        verify_subject(&tampered, &keys.jwks, ISSUER, AUDIENCE).unwrap_err(),
        JwtError::UnexpectedAlgorithm
    );
}
