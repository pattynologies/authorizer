use authorizer::authorize::Decision;
use authorizer::rest::{to_rest_response, RestAuthorizerResponse, UNAUTHORIZED};

const METHOD_ARN: &str =
    "arn:aws:execute-api:eu-west-1:123:abc/Development/GET/api/admin/shops/pattynologies/products";

#[test]
fn allow_uses_exact_method_arn_and_userid() {
    let response = to_rest_response(Decision::Allow, METHOD_ARN, "authress_user_id_001");

    let RestAuthorizerResponse::Allow(policy) = response else {
        panic!("expected allow");
    };

    assert_eq!(policy.principal_id, "authress_user_id_001");
    assert_eq!(policy.policy_document.statement[0].effect, "Allow");
    assert_eq!(
        policy.policy_document.statement[0].resource,
        vec![METHOD_ARN]
    );
    assert_eq!(
        policy.context.get("userId").map(String::as_str),
        Some("authress_user_id_001")
    );
    assert!(!policy.policy_document.statement[0]
        .resource
        .iter()
        .any(|resource| resource.ends_with("/*")));
}

#[test]
fn deny_is_unauthorized_not_stage_wildcard() {
    let response = to_rest_response(Decision::Deny, METHOD_ARN, "authress_user_id_001");

    match response {
        RestAuthorizerResponse::Unauthorized => {}
        RestAuthorizerResponse::Allow(policy) => {
            panic!("deny must not emit a policy: {policy:?}")
        }
    }
    assert_eq!(UNAUTHORIZED, "Unauthorized");
}
