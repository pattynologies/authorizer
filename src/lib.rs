pub mod authorize;
pub mod authress;
pub mod http;
pub mod jwt;
pub mod rest;
pub mod routes;
pub mod socket;

use routes::{RoutePolicy, RouteTable};

pub static PATTYNOLOGIES_ADMIN: RouteTable = RouteTable::from_static(&[RoutePolicy {
    method: "*",
    path_template: "/api/admin/shops/{shopId}/**",
    resource_template: "shops/{shopId}",
    permission: "shop:admin",
}]);

pub static UMUT_COLAK_ADMIN: RouteTable = RouteTable::from_static(&[RoutePolicy {
    method: "*",
    path_template: "/api/admin/ateliers/{atelierId}/**",
    resource_template: "ateliers/{atelierId}",
    permission: "atelier:admin",
}]);

pub static UMUT_COLAK_GUEST: RouteTable = RouteTable::from_static(&[
    RoutePolicy {
        method: "POST",
        path_template: "/api/public/ateliers/{atelierId}/booking-requests",
        resource_template: "ateliers/{atelierId}",
        permission: "atelier:guest",
    },
    RoutePolicy {
        method: "POST",
        path_template: "/api/public/ateliers/{atelierId}/reviews",
        resource_template: "ateliers/{atelierId}",
        permission: "atelier:guest",
    },
]);

pub fn umut_colak_allows_anonymous(method: &str, path: &str) -> bool {
    UMUT_COLAK_GUEST.resolve(method, path).is_some()
}
