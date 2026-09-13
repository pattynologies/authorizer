use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Serialize)]
pub struct SimpleResponse {
    #[serde(rename = "isAuthorized")]
    pub is_authorized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<HashMap<String, String>>,
}
