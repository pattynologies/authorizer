use async_trait::async_trait;
use authorizer::authorize::{authorize, AuthzError, Decision};
use authorizer::routes::{RoutePolicy, RouteTable};
use std::collections::HashSet;

struct MapChecker {
    allowed: HashSet<(String, String, String)>,
    fail: bool,
}

#[async_trait]
impl authorizer::authorize::PermissionChecker for MapChecker {
    async fn has_permission(
        &self,
        user_id: &str,
        resource: &str,
        permission: &str,
    ) -> Result<bool, AuthzError> {
        if self.fail {
            return Err(AuthzError::CheckFailed);
        }
        Ok(self
            .allowed
            .contains(&(user_id.into(), resource.into(), permission.into())))
    }
}

fn admin_table() -> RouteTable {
    RouteTable::new([RoutePolicy {
        method: "*",
        path_template: "/api/admin/shops/{shopId}/**",
        resource_template: "shops/{shopId}",
        permission: "shop:admin",
    }])
}

fn shop_admin() -> MapChecker {
    MapChecker {
        allowed: HashSet::from([(
            "user-a".into(),
            "shops/pattynologies".into(),
            "shop:admin".into(),
        )]),
        fail: false,
    }
}

#[tokio::test]
async fn shop_admin_can_list_products_for_their_shop() {
    let decision = authorize(
        "user-a",
        "GET",
        "/api/admin/shops/pattynologies/products",
        &admin_table(),
        &shop_admin(),
    )
    .await
    .expect("check");

    assert_eq!(decision, Decision::Allow);
}

#[tokio::test]
async fn shop_admin_can_list_invoices_for_their_shop() {
    let decision = authorize(
        "user-a",
        "GET",
        "/api/admin/shops/pattynologies/invoices",
        &admin_table(),
        &shop_admin(),
    )
    .await
    .expect("check");

    assert_eq!(decision, Decision::Allow);
}

#[tokio::test]
async fn shop_admin_cannot_mutate_another_shop() {
    let decision = authorize(
        "user-a",
        "PUT",
        "/api/admin/shops/other-shop/products",
        &admin_table(),
        &shop_admin(),
    )
    .await
    .expect("check");

    assert_eq!(decision, Decision::Deny);
}

#[tokio::test]
async fn unknown_path_is_denied() {
    let decision = authorize(
        "user-a",
        "GET",
        "/api/public/shops/pattynologies/packages",
        &admin_table(),
        &shop_admin(),
    )
    .await
    .expect("check");

    assert_eq!(decision, Decision::Deny);
}

#[tokio::test]
async fn checker_failure_is_not_allow() {
    let checker = MapChecker {
        allowed: HashSet::new(),
        fail: true,
    };

    let error = authorize(
        "user-a",
        "GET",
        "/api/admin/shops/pattynologies/products",
        &admin_table(),
        &checker,
    )
    .await
    .expect_err("must fail closed");

    assert_eq!(error, AuthzError::CheckFailed);
}

#[tokio::test]
async fn options_is_allowed_without_a_permission_check() {
    let checker = MapChecker {
        allowed: HashSet::new(),
        fail: true,
    };

    let decision = authorize(
        "anyone",
        "OPTIONS",
        "/api/admin/shops/pattynologies/products",
        &admin_table(),
        &checker,
    )
    .await
    .expect("check");

    assert_eq!(decision, Decision::Allow);
}
