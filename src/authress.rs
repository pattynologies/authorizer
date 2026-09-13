use crate::authorize::{AuthzError, PermissionChecker};
use async_trait::async_trait;
use authress::apis::Error as AuthressSdkError;
use authress::{AuthressClient, AuthressSettings};

pub fn encode_user_id(user_id: &str) -> String {
    url::form_urlencoded::byte_serialize(user_id.as_bytes()).collect()
}

pub struct AuthressPermissionChecker {
    client: AuthressClient,
}

impl AuthressPermissionChecker {
    pub fn new(api_url: String, service_access_key: String) -> Self {
        let settings =
            AuthressSettings::new(api_url.trim_end_matches('/').to_owned(), service_access_key);
        Self {
            client: AuthressClient::new(&settings),
        }
    }
}

#[async_trait]
impl PermissionChecker for AuthressPermissionChecker {
    async fn has_permission(
        &self,
        user_id: &str,
        resource: &str,
        permission: &str,
    ) -> Result<bool, AuthzError> {
        match self
            .client
            .user_permissions
            .authorize_user(
                encode_user_id(user_id),
                resource.to_owned(),
                permission.to_owned(),
            )
            .await
        {
            Ok(()) => Ok(true),
            Err(AuthressSdkError::ResponseError(response)) => {
                if response.status.as_u16() == 404 {
                    return Ok(false);
                }
                tracing::error!(
                    status = response.status.as_u16(),
                    body = %response.content,
                    %resource,
                    %permission,
                    "authress authorize_user http error"
                );
                Err(AuthzError::CheckFailed)
            }
            Err(error) => {
                tracing::error!(
                    %error,
                    %resource,
                    %permission,
                    "authress authorize_user request error"
                );
                Err(AuthzError::CheckFailed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::encode_user_id;

    #[test]
    fn encodes_pipe_in_subject() {
        assert_eq!(encode_user_id("google-oauth2|123"), "google-oauth2%7C123");
    }
}
