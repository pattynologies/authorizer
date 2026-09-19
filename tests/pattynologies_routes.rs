use authorizer::PATTYNOLOGIES_ADMIN;

fn resolve(method: &str, path: &str) -> (String, &'static str) {
    let matched = PATTYNOLOGIES_ADMIN
        .resolve(method, path)
        .unwrap_or_else(|| panic!("{method} {path} must be mapped"));
    (matched.resource, matched.permission)
}

#[test]
fn shop_prefix_covers_admin_proxy_paths() {
    let shop_admin = ("shops/pattynologies".into(), "shop:admin");

    assert_eq!(
        resolve("GET", "/api/admin/shops/pattynologies/products"),
        shop_admin.clone()
    );
    assert_eq!(
        resolve("GET", "/api/admin/shops/pattynologies/invoices/inv-abc/pdf"),
        shop_admin.clone()
    );
    assert_eq!(
        resolve("PUT", "/api/admin/shops/pattynologies/feature-flags/care"),
        shop_admin.clone()
    );
    assert_eq!(
        resolve("GET", "/api/admin/shops/pattynologies/feature-flags"),
        shop_admin.clone()
    );
    assert_eq!(
        resolve("PUT", "/api/admin/shops/pattynologies/settings"),
        shop_admin
    );
}

#[test]
fn admin_without_shop_id_is_absent() {
    assert!(PATTYNOLOGIES_ADMIN.resolve("GET", "/api/admin").is_none());
    assert!(PATTYNOLOGIES_ADMIN
        .resolve("GET", "/api/admin/other")
        .is_none());
}

#[test]
fn public_contact_and_webhook_paths_are_absent() {
    assert!(PATTYNOLOGIES_ADMIN
        .resolve("GET", "/api/public/shops/pattynologies/packages")
        .is_none());
    assert!(PATTYNOLOGIES_ADMIN
        .resolve("POST", "/api/public/shops/pattynologies/checkout")
        .is_none());
    assert!(PATTYNOLOGIES_ADMIN
        .resolve("POST", "/api/public/webhooks/mollie")
        .is_none());
    assert!(PATTYNOLOGIES_ADMIN
        .resolve("POST", "/api/contact")
        .is_none());
}

#[test]
fn custom_domain_stage_prefix_still_maps_to_shop_admin() {
    let (_, path) = authorizer::rest::method_and_path(
        "arn:aws:execute-api:eu-central-1:123:abc/Development/GET/api/admin/shops/pattynologies/products",
        Some("GET"),
        Some("/Development/api/admin/shops/pattynologies/products"),
    )
    .expect("path");

    assert_eq!(
        resolve("GET", &path),
        ("shops/pattynologies".into(), "shop:admin")
    );
}
