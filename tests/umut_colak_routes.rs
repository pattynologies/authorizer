use authorizer::UMUT_COLAK_ADMIN;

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
fn public_booking_paths_are_absent() {
    assert!(UMUT_COLAK_ADMIN
        .resolve(
            "POST",
            "/api/public/ateliers/umut-colak/booking-requests"
        )
        .is_none());
    assert!(UMUT_COLAK_ADMIN
        .resolve("GET", "/api/public/ateliers/umut-colak/busy-slots")
        .is_none());
}
