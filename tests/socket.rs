use authorizer::socket::{allow_anonymous, is_socket_connect, query_token};
use std::collections::HashMap;

const CONNECT_ARN: &str = "arn:aws:execute-api:eu-west-1:123:abc/Production/$connect";

#[test]
fn connect_route_is_recognized_and_rest_is_not() {
    assert!(is_socket_connect(CONNECT_ARN));
    assert!(!is_socket_connect(
        "arn:aws:execute-api:eu-west-1:123:abc/Production/GET/api/completions"
    ));
}

#[test]
fn missing_token_is_anonymous_and_carries_no_learner() {
    assert_eq!(query_token(None), None);
    let mut query = HashMap::new();
    query.insert("token".into(), "".into());
    assert_eq!(query_token(Some(&query)), None);

    let policy = allow_anonymous(CONNECT_ARN);
    assert_eq!(policy.principal_id, "anonymous");
    assert!(policy.context.is_empty());
    assert_eq!(policy.policy_document.statement[0].effect, "Allow");
    assert_eq!(
        policy.policy_document.statement[0].resource,
        vec![CONNECT_ARN]
    );
}

#[test]
fn learner_token_is_taken_from_the_query() {
    let mut query = HashMap::new();
    query.insert("token".into(), "jwt-1".into());
    assert_eq!(query_token(Some(&query)), Some("jwt-1"));
}
