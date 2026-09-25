use crate::rest::{IamPolicy, PolicyDocument, PolicyStatement};
use std::collections::HashMap;

/// WebSocket `$connect` is the only route a Lambda authorizer can see.
pub fn is_socket_connect(method_arn: &str) -> bool {
    method_arn.rsplit('/').next() == Some("$connect")
}

/// Learner tokens arrive as `token` because a browser WebSocket cannot set headers.
pub fn query_token(query: Option<&HashMap<String, String>>) -> Option<&str> {
    let query = query?;
    query
        .get("token")
        .map(String::as_str)
        .filter(|token| !token.is_empty())
}

/// A connection with no token is Echo, which must still `identify` before it is the bot.
pub fn allow_anonymous(method_arn: &str) -> IamPolicy {
    IamPolicy {
        principal_id: "anonymous".into(),
        policy_document: PolicyDocument {
            version: "2012-10-17".into(),
            statement: vec![PolicyStatement {
                action: vec!["execute-api:Invoke".into()],
                effect: "Allow".into(),
                resource: vec![method_arn.to_owned()],
            }],
        },
        context: HashMap::new(),
    }
}
