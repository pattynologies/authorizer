use authorizer::authorize::Decision;
use authorizer::rest::{method_and_path, to_rest_response, RestAuthorizerResponse, UNAUTHORIZED};

const METHOD_ARN: &str =
    "arn:aws:execute-api:eu-west-1:123:abc/Development/GET/api/admin/shops/pattynologies/products";

const UMUT_METHOD_ARN: &str = "arn:aws:execute-api:eu-central-1:123:qzi3supso0/Development/GET/api/admin/ateliers/umut-colak/booking-requests";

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

#[test]
fn custom_domain_origin_path_is_not_part_of_the_admin_route() {
    let (method, path) = method_and_path(
        UMUT_METHOD_ARN,
        Some("GET"),
        Some("/Development/api/admin/ateliers/umut-colak/booking-requests"),
    )
    .expect("request must resolve");

    assert_eq!(method, "GET");
    assert_eq!(path, "/api/admin/ateliers/umut-colak/booking-requests");
}

#[test]
fn execute_api_path_without_stage_prefix_is_unchanged() {
    let (method, path) = method_and_path(
        UMUT_METHOD_ARN,
        Some("GET"),
        Some("/api/admin/ateliers/umut-colak/booking-requests"),
    )
    .expect("request must resolve");

    assert_eq!(method, "GET");
    assert_eq!(path, "/api/admin/ateliers/umut-colak/booking-requests");
}

#[test]
fn production_stage_prefix_is_stripped() {
    let method_arn =
        "arn:aws:execute-api:eu-central-1:123:abc/Production/GET/api/admin/shops/pattynologies/products";
    let (method, path) = method_and_path(
        method_arn,
        Some("GET"),
        Some("/Production/api/admin/shops/pattynologies/products"),
    )
    .expect("request must resolve");

    assert_eq!(method, "GET");
    assert_eq!(path, "/api/admin/shops/pattynologies/products");
}

#[test]
fn method_arn_supplies_method_and_path_when_event_omits_them() {
    let (method, path) = method_and_path(UMUT_METHOD_ARN, None, None).expect("arn must parse");

    assert_eq!(method, "GET");
    assert_eq!(path, "/api/admin/ateliers/umut-colak/booking-requests");
}
