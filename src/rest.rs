use crate::authorize::Decision;
use serde::Serialize;
use std::collections::HashMap;

pub const UNAUTHORIZED: &str = "Unauthorized";

/// REST resource path for route matching.
///
/// CloudFront OriginPath `/{Environment}` plus a stage-named custom-domain
/// mapping leaves `/{stage}` on the request `path`. The RestApi route tables
/// start at `/api/...`. Strip that stage prefix when it matches `methodArn`.
pub fn method_and_path(
    method_arn: &str,
    http_method: Option<&str>,
    path: Option<&str>,
) -> Option<(String, String)> {
    let parsed = parse_method_arn(method_arn);

    if let (Some(method), Some(path)) = (http_method, path) {
        let path = match parsed.as_ref() {
            Some(parsed) => strip_stage_prefix(path, &parsed.stage),
            None => path.to_owned(),
        };
        return Some((method.to_owned(), path));
    }

    parsed.map(|parsed| (parsed.method, parsed.path))
}

struct ParsedMethodArn {
    stage: String,
    method: String,
    path: String,
}

fn parse_method_arn(method_arn: &str) -> Option<ParsedMethodArn> {
    let api_path = method_arn.split(':').next_back()?;
    let mut parts = api_path.splitn(3, '/');
    let _api_id = parts.next()?;
    let stage = parts.next()?;
    let rest = parts.next()?;
    let (method, path) = rest.split_once('/')?;
    Some(ParsedMethodArn {
        stage: stage.to_owned(),
        method: method.to_owned(),
        path: format!("/{path}"),
    })
}

fn strip_stage_prefix(path: &str, stage: &str) -> String {
    let prefix = format!("/{stage}");
    if path == prefix {
        return "/".to_owned();
    }
    if let Some(rest) = path.strip_prefix(&prefix) {
        if rest.starts_with('/') {
            return rest.to_owned();
        }
    }
    path.to_owned()
}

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
