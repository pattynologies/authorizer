use authorizer::routes::{RoutePolicy, RouteTable};

fn shop_prefix() -> RouteTable {
    RouteTable::new([RoutePolicy {
        method: "*",
        path_template: "/api/admin/shops/{shopId}/**",
        resource_template: "shops/{shopId}",
        permission: "shop:admin",
    }])
}

fn exact_products() -> RouteTable {
    RouteTable::new([RoutePolicy {
        method: "GET",
        path_template: "/api/admin/shops/{shopId}/products",
        resource_template: "shops/{shopId}",
        permission: "shop:admin",
    }])
}

#[test]
fn star_method_matches_put() {
    let matched = shop_prefix()
        .resolve("PUT", "/api/admin/shops/pattynologies/products")
        .expect("prefix");

    assert_eq!(matched.resource, "shops/pattynologies");
    assert_eq!(matched.permission, "shop:admin");
}

#[test]
fn prefix_matches_nested_invoice_path() {
    let matched = shop_prefix()
        .resolve(
            "GET",
            "/api/admin/shops/pattynologies/invoices/inv-abc/pdf",
        )
        .expect("prefix");

    assert_eq!(matched.resource, "shops/pattynologies");
}

#[test]
fn prefix_matches_shop_root() {
    let matched = shop_prefix()
        .resolve("GET", "/api/admin/shops/pattynologies")
        .expect("shop root");

    assert_eq!(matched.resource, "shops/pattynologies");
}

#[test]
fn prefix_rejects_shorter_than_shop() {
    let table = shop_prefix();

    assert!(table.resolve("GET", "/api/admin").is_none());
    assert!(table.resolve("GET", "/api/admin/shops").is_none());
    assert!(table.resolve("GET", "/api/admin/other").is_none());
}

#[test]
fn exact_template_rejects_longer_path() {
    assert!(exact_products()
        .resolve("GET", "/api/admin/shops/pattynologies/products/extra")
        .is_none());
}

#[test]
fn shop_id_must_be_valid() {
    assert!(shop_prefix()
        .resolve("GET", "/api/admin/shops/not valid/products")
        .is_none());
}
