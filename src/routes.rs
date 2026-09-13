#[derive(Debug, Clone, Copy)]
pub struct RoutePolicy {
    pub method: &'static str,
    pub path_template: &'static str,
    pub resource_template: &'static str,
    pub permission: &'static str,
}

#[derive(Debug, Clone)]
pub struct RouteMatch {
    pub resource: String,
    pub permission: &'static str,
}

#[derive(Debug, Clone)]
pub struct RouteTable {
    policies: std::borrow::Cow<'static, [RoutePolicy]>,
}

impl RouteTable {
    pub const fn from_static(policies: &'static [RoutePolicy]) -> Self {
        Self {
            policies: std::borrow::Cow::Borrowed(policies),
        }
    }

    pub fn new(policies: impl Into<Vec<RoutePolicy>>) -> Self {
        Self {
            policies: std::borrow::Cow::Owned(policies.into()),
        }
    }

    pub fn resolve(&self, method: &str, path: &str) -> Option<RouteMatch> {
        self.policies.iter().find_map(|policy| {
            if policy.method != "*" && !policy.method.eq_ignore_ascii_case(method) {
                return None;
            }
            match_template(policy.path_template, path).map(|params| RouteMatch {
                resource: interpolate(policy.resource_template, &params),
                permission: policy.permission,
            })
        })
    }

    pub fn policies(&self) -> &[RoutePolicy] {
        &self.policies
    }
}

fn match_template(template: &str, path: &str) -> Option<Vec<(String, String)>> {
    let (template, prefix) = match template.strip_suffix("/**") {
        Some(stripped) => (stripped, true),
        None => (template, false),
    };

    let template_parts: Vec<&str> = template.split('/').collect();
    let path_parts: Vec<&str> = path.split('/').collect();
    if prefix {
        if path_parts.len() < template_parts.len() {
            return None;
        }
    } else if template_parts.len() != path_parts.len() {
        return None;
    }

    let mut params = Vec::new();
    for (expected, actual) in template_parts.into_iter().zip(path_parts) {
        if let Some(name) = expected
            .strip_prefix('{')
            .and_then(|part| part.strip_suffix('}'))
        {
            if !valid_id(actual) {
                return None;
            }
            params.push((name.to_owned(), actual.to_owned()));
        } else if expected != actual {
            return None;
        }
    }
    Some(params)
}

fn interpolate(template: &str, params: &[(String, String)]) -> String {
    let mut resource = template.to_owned();
    for (name, value) in params {
        resource = resource.replace(&format!("{{{name}}}"), value);
    }
    resource
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}
