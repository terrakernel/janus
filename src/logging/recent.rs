//! The last events Janus logged (info and above, Janus's own), for the dashboard: blocks,
//! Odoo going down or coming back, reloads, certificates. A repeat of the newest event
//! (same level, message and site) only bumps its count, so a flood takes one line.
//!
//! Kept whatever `JANUS_LOG` says: it has its own filter.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

const KEEP: usize = 200;
/// A repeat further apart than this starts a new line.
const MERGE_WITHIN_MS: i64 = 10 * 60 * 1000;

#[derive(Debug, Clone)]
struct Entry {
    first_ms: i64,
    last_ms: i64,
    count: u32,
    level: Level,
    target: String,
    message: String,
    site: Option<String>,
    fields: Vec<(String, String)>,
}

#[derive(Default)]
pub struct Recent {
    entries: Mutex<VecDeque<Entry>>,
}

/// The process's list (what the dashboard shows).
pub fn recent() -> Arc<Recent> {
    static RECENT: OnceLock<Arc<Recent>> = OnceLock::new();
    RECENT.get_or_init(Arc::default).clone()
}

impl Recent {
    fn push(&self, e: Entry) {
        let mut v = self.entries.lock().expect("not poisoned");
        if let Some(last) = v.back_mut()
            && last.level == e.level
            && last.message == e.message
            && last.site == e.site
            && e.first_ms - last.last_ms < MERGE_WITHIN_MS
        {
            last.count += 1;
            last.last_ms = e.first_ms;
            last.fields = e.fields;
            return;
        }
        if v.len() == KEEP {
            v.pop_front();
        }
        v.push_back(e);
    }

    /// Newest first, at most `n`.
    pub fn json(&self, n: usize) -> Value {
        let v = self.entries.lock().expect("not poisoned");
        Value::Array(
            v.iter()
                .rev()
                .take(n)
                .map(|e| {
                    json!({
                        "first": e.first_ms,
                        "last": e.last_ms,
                        "count": e.count,
                        "level": e.level.as_str().to_ascii_lowercase(),
                        "target": e.target,
                        "message": e.message,
                        "site": e.site,
                        "fields": e.fields.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
                    })
                })
                .collect(),
        )
    }
}

/// The `tracing` layer that feeds a [`Recent`].
pub struct RecentLayer(pub Arc<Recent>);

impl<S: Subscriber> Layer<S> for RecentLayer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let meta = event.metadata();
        if *meta.level() > Level::INFO || !meta.target().starts_with("janus") {
            return;
        }
        let mut v = Fields::default();
        event.record(&mut v);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        self.0.push(Entry {
            first_ms: now,
            last_ms: now,
            count: 1,
            level: *meta.level(),
            target: meta.target().to_owned(),
            message: v.message,
            site: v.site,
            fields: v.fields,
        });
    }
}

#[derive(Default)]
struct Fields {
    message: String,
    site: Option<String>,
    fields: Vec<(String, String)>,
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let mut s = String::new();
        let _ = write!(s, "{value:?}");
        self.record_str(field, &s);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let value: String = value.chars().take(500).collect();
        match field.name() {
            "message" => self.message = value,
            "site" => self.site = Some(value),
            name if self.fields.len() < 12 => self.fields.push((name.to_owned(), value)),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt;

    #[test]
    fn keeps_janus_events_and_merges_repeats() {
        let r = Arc::new(Recent::default());
        let sub = tracing_subscriber::registry().with(RecentLayer(r.clone()));
        tracing::subscriber::with_default(sub, || {
            tracing::info!(target: "janus::odoo", site = "a.test", "Odoo accepts connections again");
            for _ in 0..3 {
                tracing::warn!(target: "janus::proxy", site = "a.test", path = "/odoo", "upstream request failed");
            }
            tracing::warn!(target: "janus::proxy", site = "b.test", "upstream request failed");
            tracing::debug!(target: "janus::proxy", "not kept");
            tracing::warn!(target: "hyper", "not ours");
        });
        let j = r.json(10);
        let a = j.as_array().unwrap();
        assert_eq!(a.len(), 3, "{j}");
        assert_eq!(a[0]["site"], "b.test");
        assert_eq!(a[1]["count"], 3);
        assert_eq!(a[1]["level"], "warn");
        assert_eq!(a[1]["fields"][0], json!(["path", "/odoo"]));
        assert_eq!(a[2]["message"], "Odoo accepts connections again");
    }
}
