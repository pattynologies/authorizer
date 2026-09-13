use crate::routes::RouteTable;
use async_trait::async_trait;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthzError {
    CheckFailed,
}

#[async_trait]
pub trait PermissionChecker {
    async fn has_permission(
        &self,
        user_id: &str,
        resource: &str,
        permission: &str,
    ) -> Result<bool, AuthzError>;
}

pub async fn authorize(
    user_id: &str,
    method: &str,
    path: &str,
    routes: &RouteTable,
    checker: &impl PermissionChecker,
) -> Result<Decision, AuthzError> {
    if method.eq_ignore_ascii_case("OPTIONS") {
        return Ok(Decision::Allow);
    }

    let Some(matched) = routes.resolve(method, path) else {
        return Ok(Decision::Deny);
    };

    if checker
        .has_permission(user_id, &matched.resource, matched.permission)
        .await?
    {
        Ok(Decision::Allow)
    } else {
        Ok(Decision::Deny)
    }
}
