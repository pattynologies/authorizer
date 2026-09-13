use crate::authorize::Decision;
use serde::Serialize;
use std::collections::HashMap;

pub const UNAUTHORIZED: &str = "Unauthorized";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IamPolicy {
    pub principal_id: String,
    pub policy_document: PolicyDocument,
    pub context: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PolicyDocument {
    pub version: String,
    pub statement: Vec<PolicyStatement>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct PolicyStatement {
    pub action: Vec<String>,
    pub effect: String,
    pub resource: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum RestAuthorizerResponse {
    Allow(IamPolicy),
    Unauthorized,
}

pub fn to_rest_response(
    decision: Decision,
    method_arn: &str,
    user_id: &str,
) -> RestAuthorizerResponse {
    match decision {
        Decision::Allow => RestAuthorizerResponse::Allow(IamPolicy {
            principal_id: user_id.to_owned(),
            policy_document: PolicyDocument {
                version: "2012-10-17".into(),
                statement: vec![PolicyStatement {
                    action: vec!["execute-api:Invoke".into()],
                    effect: "Allow".into(),
                    resource: vec![method_arn.to_owned()],
                }],
            },
            context: HashMap::from([("userId".into(), user_id.to_owned())]),
        }),
        Decision::Deny => RestAuthorizerResponse::Unauthorized,
    }
}

impl RestAuthorizerResponse {
    pub fn error_message(&self) -> Option<&'static str> {
        match self {
            Self::Unauthorized => Some(UNAUTHORIZED),
            Self::Allow(_) => None,
        }
    }
}
