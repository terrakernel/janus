//! Which requests are login attempts, for which account, and whether Odoo accepted them.
//!
//! | Endpoint | Kind | Login name from | Failure when Odoo answers |
//! |---|---|---|---|
//! | `POST /web/login` | Login | form `login` | `200` (login page again); success is a redirect |
//! | `POST /web/login/totp` | Totp | — | `200`; success is a redirect |
//! | `POST /web/session/authenticate` | Login | JSON `params.login` | JSON-RPC `error`, or no `uid` |
//! | `/jsonrpc` `common.login/authenticate` | Login | `params.args[1]` | `result` false/null, or `error` |
//! | `/xmlrpc[/2]/common` `login/authenticate` | Login | 2nd param | `<boolean>0</boolean>` or a fault |
//! | `/jsonrpc` `object.*`, `/xmlrpc[/2]/object` | Api | — | an `AccessDenied` error / fault |
//! | `POST /web/reset_password` | ResetPassword | form `login` | (rate only) |
//! | `POST /web/signup` | Signup | — | (rate only) |
//!
//! Paths are matched as Odoo routes them (see [`super::route::OdooPath`]), so `/fr_FR/web/login` or
//! `/web//login` are login attempts too.

use http::{HeaderMap, Method, StatusCode, header};
use serde_json::Value;

use super::route::OdooPath;
use crate::throttle::Kind;

/// Largest request body read to find the login name (login forms are tiny).
pub const MAX_FORM: usize = 64 << 10;
/// Largest Odoo answer read to judge an attempt; bigger ones aren't judged.
pub const MAX_ANSWER: usize = 256 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    LoginForm,
    Totp,
    SessionAuthenticate,
    ResetPassword,
    Signup,
    /// `/jsonrpc`: depends on the body.
    JsonRpc,
    XmlRpcCommon,
    XmlRpcObject,
}

impl Endpoint {
    #[cfg(test)]
    pub fn of(method: &Method, path: &str) -> Option<Self> {
        Self::of_path(method, &OdooPath::new(path))
    }

    pub fn of_path(method: &Method, path: &OdooPath<'_>) -> Option<Self> {
        if path.is("/jsonrpc") {
            return Some(Self::JsonRpc);
        }
        if ["/xmlrpc/2/common", "/xmlrpc/common"]
            .iter()
            .any(|t| path.is(t))
        {
            return Some(Self::XmlRpcCommon);
        }
        if ["/xmlrpc/2/object", "/xmlrpc/object"]
            .iter()
            .any(|t| path.is(t))
        {
            return Some(Self::XmlRpcObject);
        }
        if *method != Method::POST {
            return None;
        }
        [
            ("/web/login", Self::LoginForm),
            ("/web/login/totp", Self::Totp),
            ("/web/session/authenticate", Self::SessionAuthenticate),
            ("/web/reset_password", Self::ResetPassword),
            ("/web/signup", Self::Signup),
        ]
        .into_iter()
        .find(|(t, _)| path.is(t))
        .map(|(_, e)| e)
    }

    /// How much of the body may be read: login forms are tiny, RPC data calls (attachments)
    /// may be as large as the site allows.
    pub fn body_limit(self, max_body: usize) -> usize {
        match self {
            Self::XmlRpcObject => max_body,
            _ => MAX_FORM.min(max_body),
        }
    }

    /// Whether the request body must be read to classify it or find the login name.
    pub fn reads_body(self) -> bool {
        !matches!(self, Self::Totp | Self::Signup)
    }
}

/// A classified attempt: what it is and for which login, if known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classified {
    pub kind: Kind,
    pub login: Option<String>,
    /// How to judge Odoo's answer.
    pub judge: Judge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judge {
    /// Redirect = success, `200` = failure.
    Redirect,
    SessionJson,
    JsonRpcLogin,
    JsonRpcObject,
    XmlRpcLogin,
    XmlRpcObject,
    None,
}

impl Judge {
    pub fn needs_body(self) -> bool {
        !matches!(self, Judge::Redirect | Judge::None)
    }
}

/// Classifies a request; `body` is the request body when [`Endpoint::reads_body`].
/// `None`: not something the throttle cares about (e.g. `common.version`).
pub fn classify(ep: Endpoint, headers: &HeaderMap, body: &[u8]) -> Option<Classified> {
    let c = |kind, login, judge| Some(Classified { kind, login, judge });
    match ep {
        Endpoint::LoginForm => c(
            Kind::Login,
            form_field(headers, body, "login"),
            Judge::Redirect,
        ),
        Endpoint::Totp => c(Kind::Totp, None, Judge::Redirect),
        Endpoint::ResetPassword => c(
            Kind::ResetPassword,
            form_field(headers, body, "login"),
            Judge::None,
        ),
        Endpoint::Signup => c(Kind::Signup, None, Judge::None),
        Endpoint::SessionAuthenticate => {
            let v: Value = serde_json::from_slice(body).ok()?;
            let login = v
                .pointer("/params/login")
                .and_then(Value::as_str)
                .map(str::to_owned);
            c(Kind::Login, login, Judge::SessionJson)
        }
        Endpoint::JsonRpc => {
            let v: Value = serde_json::from_slice(body).ok()?;
            let p = v.get("params")?;
            match (
                p.get("service")?.as_str()?,
                p.get("method").and_then(Value::as_str),
            ) {
                ("common", Some("login" | "authenticate")) => {
                    let login = p
                        .pointer("/args/1")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    c(Kind::Login, login, Judge::JsonRpcLogin)
                }
                ("object", _) => {
                    // Data calls carry (db, uid, password, …): key them by uid.
                    let uid = p
                        .pointer("/args/1")
                        .and_then(Value::as_i64)
                        .map(|u| format!("uid:{u}"));
                    c(Kind::Api, uid, Judge::JsonRpcObject)
                }
                _ => None,
            }
        }
        Endpoint::XmlRpcCommon => {
            let xml = std::str::from_utf8(body).ok()?;
            match xml_method(xml)? {
                "login" | "authenticate" => c(Kind::Login, xml_param(xml, 1), Judge::XmlRpcLogin),
                _ => None,
            }
        }
        Endpoint::XmlRpcObject => {
            let uid = std::str::from_utf8(body)
                .ok()
                .and_then(|x| xml_int_param(x, 1))
                .map(|u| format!("uid:{u}"));
            c(Kind::Api, uid, Judge::XmlRpcObject)
        }
    }
}

/// `Some(true)`: Odoo accepted the credentials; `Some(false)`: refused; `None`: can't tell.
pub fn judge(judge: Judge, status: StatusCode, body: Option<&[u8]>) -> Option<bool> {
    match judge {
        Judge::None => None,
        // Odoo answers a good password with 303 (302 in old versions). 301/307/308 are
        // werkzeug's URL clean-ups (`/web//login` → `/web/login`): no verdict, or an attacker
        // could reset their failure count with them.
        Judge::Redirect => match status {
            StatusCode::SEE_OTHER | StatusCode::FOUND => Some(true),
            StatusCode::OK => Some(false),
            _ => None,
        },
        _ if status != StatusCode::OK => None,
        Judge::SessionJson | Judge::JsonRpcLogin | Judge::JsonRpcObject => {
            let v: Value = serde_json::from_slice(body?).ok()?;
            if let Some(err) = v.get("error") {
                let denied = err
                    .pointer("/data/name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| n.ends_with("AccessDenied"));
                return match judge {
                    Judge::JsonRpcObject => denied.then_some(false),
                    _ => Some(false),
                };
            }
            let result = v.get("result")?;
            match judge {
                Judge::SessionJson => Some(result.get("uid").is_some_and(|u| u.as_i64().is_some())),
                Judge::JsonRpcLogin => Some(result.as_i64().is_some_and(|uid| uid > 0)),
                _ => Some(true),
            }
        }
        Judge::XmlRpcLogin | Judge::XmlRpcObject => {
            let xml = std::str::from_utf8(body?).ok()?;
            let compact: String = xml.split_whitespace().collect();
            if compact.contains("<fault>") {
                let denied = compact.contains("<name>faultCode</name><value><int>3</int>")
                    || xml.contains("Access Denied")
                    || xml.contains("AccessDenied");
                return match judge {
                    Judge::XmlRpcObject => denied.then_some(false),
                    _ => Some(false),
                };
            }
            match judge {
                Judge::XmlRpcLogin => Some(
                    !compact.contains("<params><param><value><boolean>0</boolean>")
                        && (compact.contains("<int>") || compact.contains("<i4>")),
                ),
                _ => Some(true),
            }
        }
    }
}

/// One field of an `application/x-www-form-urlencoded` body.
fn form_field(headers: &HeaderMap, body: &[u8], name: &str) -> Option<String> {
    let ct = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    if !ct
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("application/x-www-form-urlencoded")
    {
        return None;
    }
    let body = std::str::from_utf8(body).ok()?;
    body.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (url_decode(k) == name).then(|| url_decode(v))
    })
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = |c: u8| (c as char).to_digit(16);
                if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The `n`th parameter of an XML-RPC call as an integer (`<int>` / `<i4>`).
fn xml_int_param(xml: &str, n: usize) -> Option<i64> {
    let params = &xml[xml.find("<params>")?..];
    let param = params.split("<param>").nth(n + 1)?;
    let compact: String = param.split_whitespace().collect();
    let v = compact.strip_prefix("<value>")?;
    let v = v.strip_prefix("<int>").or_else(|| v.strip_prefix("<i4>"))?;
    v[..v.find('<')?].parse().ok()
}

/// `<methodName>…</methodName>` of an XML-RPC call.
fn xml_method(xml: &str) -> Option<&str> {
    let start = xml.find("<methodName>")? + "<methodName>".len();
    let end = start + xml[start..].find("</methodName>")?;
    Some(xml[start..end].trim())
}

/// The `n`th parameter of an XML-RPC call as a string (`<string>x</string>` or a bare
/// `<value>x</value>`, which XML-RPC also reads as a string).
fn xml_param(xml: &str, n: usize) -> Option<String> {
    let params = &xml[xml.find("<params>")?..];
    let param = params.split("<param>").nth(n + 1)?;
    let value = &param[param.find("<value>")? + "<value>".len()..];
    let value = &value[..value.find("</value>")?];
    let value = value.trim();
    let inner = value
        .strip_prefix("<string>")
        .and_then(|v| v.strip_suffix("</string>"))
        .unwrap_or(value);
    if inner.starts_with('<') {
        return None; // another type
    }
    Some(
        inner
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_TYPE,
            "application/x-www-form-urlencoded".parse().unwrap(),
        );
        h
    }

    #[test]
    fn endpoints_as_odoo_routes_them() {
        let post = Method::POST;
        for p in [
            "/web/login",
            "/web/login/",
            "/web//login",
            "/fr_FR/web/login",
            "/WEB/%6Cogin",
            "/web/x/../login",
        ] {
            assert_eq!(Endpoint::of(&post, p), Some(Endpoint::LoginForm), "{p}");
        }
        assert_eq!(Endpoint::of(&Method::GET, "/web/login"), None);
        assert_eq!(Endpoint::of(&post, "/web/login/totp"), Some(Endpoint::Totp));
        assert_eq!(
            Endpoint::of(&post, "/web/session/authenticate"),
            Some(Endpoint::SessionAuthenticate)
        );
        assert_eq!(
            Endpoint::of(&Method::GET, "/xmlrpc/2/common"),
            Some(Endpoint::XmlRpcCommon)
        );
        assert_eq!(
            Endpoint::of(&post, "/xmlrpc/object"),
            Some(Endpoint::XmlRpcObject)
        );
        assert_eq!(Endpoint::of(&post, "/web/dataset/call_kw"), None);
    }

    #[test]
    fn login_names() {
        let body = b"csrf_token=abc&login=Alice%40example.com&password=p%26ss+word&redirect=";
        let c = classify(Endpoint::LoginForm, &form(), body).unwrap();
        assert_eq!(
            (c.kind, c.login.as_deref()),
            (Kind::Login, Some("Alice@example.com"))
        );
        assert_eq!(
            classify(Endpoint::LoginForm, &HeaderMap::new(), body)
                .unwrap()
                .login,
            None
        );

        let j = br#"{"jsonrpc":"2.0","params":{"db":"prod","login":"bob","password":"x"}}"#;
        assert_eq!(
            classify(Endpoint::SessionAuthenticate, &HeaderMap::new(), j)
                .unwrap()
                .login
                .as_deref(),
            Some("bob")
        );

        let rpc = |service: &str, method: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","method":"call","params":{{"service":"{service}","method":"{method}","args":["prod","carol","pw",{{}}]}}}}"#
            )
        };
        let c = classify(
            Endpoint::JsonRpc,
            &HeaderMap::new(),
            rpc("common", "authenticate").as_bytes(),
        )
        .unwrap();
        assert_eq!((c.kind, c.login.as_deref()), (Kind::Login, Some("carol")));
        assert_eq!(
            classify(
                Endpoint::JsonRpc,
                &HeaderMap::new(),
                rpc("common", "version").as_bytes()
            ),
            None
        );
        let obj = r#"{"jsonrpc":"2.0","method":"call","params":{"service":"object","method":"execute_kw","args":["prod",7,"pw","res.partner","search",[[]]]}}"#;
        let c = classify(Endpoint::JsonRpc, &HeaderMap::new(), obj.as_bytes()).unwrap();
        assert_eq!((c.kind, c.login.as_deref()), (Kind::Api, Some("uid:7")));
        let xobj = "<?xml version='1.0'?>\n<methodCall>\n<methodName>execute_kw</methodName>\n<params>\n<param>\n<value><string>prod</string></value>\n</param>\n<param>\n<value><int>7</int></value>\n</param>\n</params>\n</methodCall>\n";
        assert_eq!(
            classify(Endpoint::XmlRpcObject, &HeaderMap::new(), xobj.as_bytes())
                .unwrap()
                .login
                .as_deref(),
            Some("uid:7")
        );

        let xml = "<?xml version='1.0'?>\n<methodCall>\n<methodName>authenticate</methodName>\n<params>\n\
                   <param>\n<value><string>prod</string></value>\n</param>\n<param>\n<value><string>d&amp;ve</string></value>\n</param>\n\
                   <param>\n<value><string>pw</string></value>\n</param>\n<param>\n<value><struct>\n</struct></value>\n</param>\n</params>\n</methodCall>\n";
        let c = classify(Endpoint::XmlRpcCommon, &HeaderMap::new(), xml.as_bytes()).unwrap();
        assert_eq!((c.kind, c.login.as_deref()), (Kind::Login, Some("d&ve")));
        let bare = xml.replace(
            "<value><string>d&amp;ve</string></value>",
            "<value>eve</value>",
        );
        assert_eq!(
            classify(Endpoint::XmlRpcCommon, &HeaderMap::new(), bare.as_bytes())
                .unwrap()
                .login
                .as_deref(),
            Some("eve")
        );
        let version = "<methodCall><methodName>version</methodName><params></params></methodCall>";
        assert_eq!(
            classify(
                Endpoint::XmlRpcCommon,
                &HeaderMap::new(),
                version.as_bytes()
            ),
            None
        );
    }

    #[test]
    fn judging_answers() {
        let ok = StatusCode::OK;
        assert_eq!(
            judge(Judge::Redirect, StatusCode::SEE_OTHER, None),
            Some(true)
        );
        assert_eq!(
            judge(Judge::Redirect, StatusCode::PERMANENT_REDIRECT, None),
            None
        );
        assert_eq!(
            judge(Judge::Redirect, StatusCode::TEMPORARY_REDIRECT, None),
            None
        );
        assert_eq!(judge(Judge::Redirect, ok, None), Some(false));
        assert_eq!(judge(Judge::Redirect, StatusCode::BAD_REQUEST, None), None);

        let denied = br#"{"jsonrpc":"2.0","id":1,"error":{"code":200,"message":"Odoo Server Error","data":{"name":"odoo.exceptions.AccessDenied","message":"Access Denied"}}}"#;
        let other = br#"{"jsonrpc":"2.0","id":1,"error":{"code":200,"message":"Odoo Server Error","data":{"name":"odoo.exceptions.UserError"}}}"#;
        assert_eq!(judge(Judge::SessionJson, ok, Some(denied)), Some(false));
        assert_eq!(
            judge(
                Judge::SessionJson,
                ok,
                Some(br#"{"result":{"uid":2,"name":"x"}}"#)
            ),
            Some(true)
        );
        assert_eq!(
            judge(Judge::JsonRpcLogin, ok, Some(br#"{"result":false}"#)),
            Some(false)
        );
        assert_eq!(
            judge(Judge::JsonRpcLogin, ok, Some(br#"{"result":2}"#)),
            Some(true)
        );
        assert_eq!(judge(Judge::JsonRpcObject, ok, Some(denied)), Some(false));
        assert_eq!(judge(Judge::JsonRpcObject, ok, Some(other)), None);
        assert_eq!(
            judge(Judge::JsonRpcObject, ok, Some(br#"{"result":[1,2]}"#)),
            Some(true)
        );
        assert_eq!(judge(Judge::JsonRpcObject, ok, None), None);

        let fault = "<?xml version='1.0'?>\n<methodResponse>\n<fault>\n<value><struct>\n<member>\n<name>faultCode</name>\n<value><int>3</int></value>\n</member>\n<member>\n<name>faultString</name>\n<value><string>Access Denied</string></value>\n</member>\n</struct></value>\n</fault>\n</methodResponse>\n";
        let falsy = "<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><boolean>0</boolean></value>\n</param>\n</params>\n</methodResponse>\n";
        let uid = "<?xml version='1.0'?>\n<methodResponse>\n<params>\n<param>\n<value><int>2</int></value>\n</param>\n</params>\n</methodResponse>\n";
        assert_eq!(
            judge(Judge::XmlRpcLogin, ok, Some(fault.as_bytes())),
            Some(false)
        );
        assert_eq!(
            judge(Judge::XmlRpcLogin, ok, Some(falsy.as_bytes())),
            Some(false)
        );
        assert_eq!(
            judge(Judge::XmlRpcLogin, ok, Some(uid.as_bytes())),
            Some(true)
        );
        assert_eq!(
            judge(Judge::XmlRpcObject, ok, Some(fault.as_bytes())),
            Some(false)
        );
        assert_eq!(
            judge(Judge::XmlRpcObject, ok, Some(falsy.as_bytes())),
            Some(true)
        );
    }
}
