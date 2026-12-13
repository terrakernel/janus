//! `/jsonrpc` inspection: Odoo's `db` service (create, drop, backup, restore, …) is reachable
//! through `/jsonrpc` with `"params": {"service": "db"}`, which no path rule can block.
//! The body is read in full (bounded by the site's `max_body`), checked, then replayed.
//!
//! Anything Janus can't parse is rejected rather than forwarded: a parser difference
//! (duplicate keys, odd encodings) must not let a `db` call through.

use std::fmt;
use std::marker::PhantomData;

use bytes::Bytes;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use hyper::body::Incoming;
use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

pub enum Verdict {
    /// Readable: the bytes to forward, and whether it calls the `db` service.
    Checked {
        bytes: Bytes,
        db: bool,
    },
    TooLarge,
    /// Unreadable, or not a JSON-RPC object Janus can check.
    Invalid,
}

pub async fn inspect(body: Incoming, max: usize) -> Verdict {
    let bytes = match Limited::new(body, max).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) if e.is::<LengthLimitError>() => return Verdict::TooLarge,
        Err(_) => return Verdict::Invalid,
    };
    match calls_db_service(&bytes) {
        Some(db) => Verdict::Checked { bytes, db },
        None => Verdict::Invalid,
    }
}

/// `Some(true)` if the body calls the `db` service, `None` if it can't be checked.
///
/// Strict on purpose, so Janus never reads a body differently from Odoo: the body and its
/// `params` must be JSON objects (Odoo also accepts a list of pairs for `params`, via
/// `dict()`), and a repeated `params` or `service` key is refused (Python's json would keep
/// the last one).
fn calls_db_service(body: &[u8]) -> Option<bool> {
    let call: ObjectField<ObjectField<String>> = serde_json::from_slice(body).ok()?;
    Some(
        call.0
            .and_then(|params| params.0)
            .is_some_and(|s| s == "db"),
    )
}

/// Reads one key from a JSON object (only from an object), skipping the rest:
/// `params` at the top level, then `service` inside it.
struct ObjectField<T>(Option<T>);

trait FieldName {
    const NAME: &'static str;
}
impl FieldName for ObjectField<ObjectField<String>> {
    const NAME: &'static str = "params";
}
impl FieldName for ObjectField<String> {
    const NAME: &'static str = "service";
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ObjectField<T>
where
    Self: FieldName,
{
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T>
        where
            ObjectField<T>: FieldName,
        {
            type Value = ObjectField<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let name = <ObjectField<T> as FieldName>::NAME;
                let mut found = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == name {
                        if found.is_some() {
                            return Err(de::Error::duplicate_field(name));
                        }
                        found = Some(map.next_value()?);
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(ObjectField(found))
            }
        }
        d.deserialize_map(V(PhantomData))
    }
}

#[cfg(test)]
mod tests {
    use super::calls_db_service as db;

    #[test]
    fn detects_db_service() {
        let call = |service: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","method":"call","params":{{"service":"{service}","method":"list","args":[]}},"id":1}}"#
            )
        };
        assert_eq!(db(call("db").as_bytes()), Some(true));
        assert_eq!(db(call("d\\u0062").as_bytes()), Some(true));
        assert_eq!(db(call("object").as_bytes()), Some(false));
        assert_eq!(db(call("common").as_bytes()), Some(false));
        assert_eq!(
            db(br#"{"jsonrpc":"2.0","method":"call","params":{"service":"db"}}"#),
            Some(true)
        );
        assert_eq!(db(br#"{"jsonrpc":"2.0","method":"call"}"#), Some(false));
    }

    #[test]
    fn rejects_what_it_cannot_check() {
        assert_eq!(
            db(br#"{"params":{"service":"common","service":"db"}}"#),
            None
        );
        assert_eq!(
            db(br#"{"params":{"service":"common"},"params":{"service":"db"}}"#),
            None
        );
        assert_eq!(db(br#"[{"params":{"service":"db"}}]"#), None);
        assert_eq!(db(b"not json"), None);
        assert_eq!(db(b""), None);
        assert_eq!(db(br#"{"params":{"service":7}}"#), None);
        assert_eq!(
            db(br#"{"params":[["service","db"],["method","list"]]}"#),
            None
        );
        assert_eq!(db(br#"{"params":["db"]}"#), None);
        assert_eq!(db(br#"{"params":null}"#), None);
    }
}
