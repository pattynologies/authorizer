use authorizer::{UMUT_COLAK_ADMIN, UMUT_COLAK_GUEST};

fn resolve(method: &str, path: &str) -> (String, &'static str) {
    let matched = UMUT_COLAK_ADMIN
        .resolve(method, path)
        .unwrap_or_else(|| panic!("{method} {path} must be mapped"));
    (matched.resource, matched.permission)
}

#[test]
fn atelier_prefix_covers_admin_proxy_paths() {
    let atelier_admin = ("ateliers/umut-colak".into(), "atelier:admin");

    assert_eq!(
        resolve("GET", "/api/admin/ateliers/umut-colak/booking-requests"),
        atelier_admin.clone()
    );
    assert_eq!(
        resolve(
            "PATCH",
            "/api/admin/ateliers/umut-colak/booking-requests/req_abc"
        ),
        atelier_admin.clone()
    );
    assert_eq!(
        resolve(
            "DELETE",
            "/api/admin/ateliers/umut-colak/booking-requests/req_abc"
        ),
        atelier_admin
    );
}

#[test]
fn admin_without_atelier_id_is_absent() {
    assert!(UMUT_COLAK_ADMIN.resolve("GET", "/api/admin").is_none());
    assert!(UMUT_COLAK_ADMIN
        .resolve("GET", "/api/admin/other")
        .is_none());
}

#[test]
fn public_booking_paths_are_absent_from_admin() {
    assert!(UMUT_COLAK_ADMIN
        .resolve("POST", "/api/public/ateliers/umut-colak/booking-requests")
        .is_none());
    assert!(UMUT_COLAK_ADMIN
        .resolve("GET", "/api/public/ateliers/umut-colak/busy-slots")
        .is_none());
}

#[test]
fn public_posts_are_guest_authenticated_only() {
    let guest = UMUT_COLAK_GUEST
        .resolve("POST", "/api/public/ateliers/umut-colak/booking-requests")
        .expect("booking POST");
    assert_eq!(guest.resource, "ateliers/umut-colak");
    assert_eq!(guest.permission, "atelier:guest");

    let review = UMUT_COLAK_GUEST
        .resolve("POST", "/api/public/ateliers/umut-colak/reviews")
        .expect("review POST");
    assert_eq!(review.resource, "ateliers/umut-colak");

    assert!(UMUT_COLAK_GUEST
        .resolve("GET", "/api/public/ateliers/umut-colak/reviews")
        .is_none());
    assert!(UMUT_COLAK_GUEST
        .resolve("GET", "/api/public/ateliers/umut-colak/busy-slots")
        .is_none());
}

#[test]
fn guest_posts_allow_anonymous() {
    assert!(authorizer::umut_colak_allows_anonymous(
        "POST",
        "/api/public/ateliers/umut-colak/booking-requests"
    ));
    assert!(authorizer::umut_colak_allows_anonymous(
        "POST",
        "/api/public/ateliers/umut-colak/reviews"
    ));
    assert!(!authorizer::umut_colak_allows_anonymous(
        "GET",
        "/api/admin/ateliers/umut-colak/booking-requests"
    ));
}

#[test]
fn custom_domain_stage_prefix_still_maps_to_atelier_admin() {
    let (_, path) = authorizer::rest::method_and_path(
        "arn:aws:execute-api:eu-central-1:123:qzi3supso0/Development/GET/api/admin/ateliers/umut-colak/booking-requests",
        Some("GET"),
        Some("/Development/api/admin/ateliers/umut-colak/booking-requests"),
    )
    .expect("path");

    assert_eq!(
        resolve("GET", &path),
        ("ateliers/umut-colak".into(), "atelier:admin")
    );
}
