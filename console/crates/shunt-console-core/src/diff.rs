use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::Value;
use shunt_config::PluginSchemaRegistry;

use crate::models::{
    DiffChangeKind, DiffSummary, ResourceDiffItem, StructuredDiff, TopologyResourceKind,
};

/// Redacts inline secrets in a serialized `GatewayConfig` or resource `spec` JSON tree while
/// preserving `"secret:<slug>"` and `"env:<VAR>"` references intact.
pub fn redact_inline_secrets_preserving_refs(val: &mut Value) {
    redact_recursive(val, None);
}

/// Redacts inline secrets inside a single `PluginAttachment` JSON object (or a resource spec
/// representing a `GlobalPlugin`, `RouteGroup`, `Route`, `State`, `Server`, or `Telemetry`).
pub fn redact_resource_spec(kind: TopologyResourceKind, spec: &mut Value) {
    match kind {
        TopologyResourceKind::GlobalPlugin => redact_plugin_attachment(spec),
        TopologyResourceKind::RouteGroup | TopologyResourceKind::Route => {
            redact_recursive(spec, None);
            if let Some(plugins) = spec.get_mut("plugins").and_then(Value::as_array_mut) {
                for p in plugins {
                    redact_plugin_attachment(p);
                }
            }
        }
        TopologyResourceKind::Server => {
            if let Some(tls) = spec.get_mut("tls").and_then(Value::as_object_mut) {
                for field in ["key_pem", "cert_pem", "client_ca_pem"] {
                    if let Some(v) = tls.get_mut(field) {
                        redact_secret_leaf(v);
                    }
                }
                if let Some(sni_arr) = tls.get_mut("sni").and_then(Value::as_array_mut) {
                    for entry in sni_arr {
                        if let Some(obj) = entry.as_object_mut() {
                            for field in ["key_pem", "cert_pem"] {
                                if let Some(v) = obj.get_mut(field) {
                                    redact_secret_leaf(v);
                                }
                            }
                        }
                    }
                }
            }
            redact_recursive(spec, None);
        }
        TopologyResourceKind::State => {
            if let Some(obj) = spec.as_object_mut() {
                if let Some(v) = obj.get_mut("password") {
                    redact_secret_leaf(v);
                }
                if let Some(Value::String(url)) = obj.get_mut("url")
                    && url_has_embedded_credentials(url)
                {
                    *url = "[REDACTED]".to_owned();
                }
            }
            redact_recursive(spec, None);
        }
        TopologyResourceKind::Telemetry => {
            if let Some(headers) = spec.get_mut("headers").and_then(Value::as_object_mut) {
                for (k, v) in headers.iter_mut() {
                    if is_secret_key(k) {
                        redact_secret_leaf(v);
                    }
                }
            }
            redact_recursive(spec, None);
        }
        _ => redact_recursive(spec, None),
    }
}

fn redact_recursive(val: &mut Value, parent_key: Option<&str>) {
    match val {
        Value::Object(map) => {
            let is_gateway_plugins = map.contains_key("name") && map.contains_key("config");
            if is_gateway_plugins && map.get("name").and_then(Value::as_str).is_some() {
                redact_plugin_attachment_obj(map);
                return;
            }
            for (k, v) in map.iter_mut() {
                if is_secret_key(k) {
                    redact_secret_leaf(v);
                } else if k == "url"
                    && let Value::String(s) = v
                    && url_has_embedded_credentials(s)
                {
                    *s = "[REDACTED]".to_owned();
                } else if parent_key == Some("headers") && is_secret_key(k) {
                    redact_secret_leaf(v);
                } else {
                    redact_recursive(v, Some(k));
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                redact_recursive(item, parent_key);
            }
        }
        _ => {}
    }
}

fn redact_plugin_attachment(val: &mut Value) {
    if let Some(map) = val.as_object_mut() {
        redact_plugin_attachment_obj(map);
    }
}

fn redact_plugin_attachment_obj(map: &mut serde_json::Map<String, Value>) {
    let plugin_name = map
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if let Some(cfg) = map.get_mut("config") {
        if let Some(desc) = PluginSchemaRegistry::builtin().get(&plugin_name) {
            for pattern in desc.secret_fields {
                let segs: Vec<&str> = pattern.split('.').collect();
                redact_at_pattern(cfg, &segs);
            }
        }
        redact_recursive(cfg, None);
    }
}

fn redact_at_pattern(val: &mut Value, segs: &[&str]) {
    let Some((head, tail)) = segs.split_first() else {
        redact_secret_leaf(val);
        return;
    };
    if let Some(arr_field) = head.strip_suffix("[]") {
        if let Some(arr) = val.get_mut(arr_field).and_then(Value::as_array_mut) {
            for item in arr {
                redact_at_pattern(item, tail);
            }
        }
    } else if *head == "*" {
        if let Some(obj) = val.as_object_mut() {
            for (_, v) in obj.iter_mut() {
                redact_at_pattern(v, tail);
            }
        }
    } else if let Some(child) = val.get_mut(*head) {
        redact_at_pattern(child, tail);
    }
}

fn redact_secret_leaf(val: &mut Value) {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with("secret:")
                && !trimmed.starts_with("env:")
                && !trimmed.starts_with("sha256:")
                && trimmed != "[REDACTED]"
            {
                *s = "[REDACTED]".to_owned();
            }
        }
        Value::Array(arr) => {
            for item in arr {
                redact_secret_leaf(item);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_secret_key(k) || v.is_string() {
                    redact_secret_leaf(v);
                }
            }
        }
        _ => {}
    }
}

pub fn url_has_embedded_credentials(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.starts_with("secret:") || trimmed.starts_with("env:") {
        return false;
    }
    if let Some((_, rest)) = trimmed.split_once("://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        return authority.contains('@');
    }
    false
}

pub fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "authorization",
        "private_key",
        "key_pem",
        "credential",
        "routing_key",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

/// Computes a structured per-resource diff between two sets of `(kind, slug, redacted_spec)`.
pub fn compute_structured_diff(
    base_resources: &[(TopologyResourceKind, String, Value)],
    target_resources: &[(TopologyResourceKind, String, Value)],
) -> StructuredDiff {
    let mut base_map: BTreeMap<(&'static str, String), (TopologyResourceKind, Value)> =
        BTreeMap::new();
    for (kind, slug, spec) in base_resources {
        let mut redacted = spec.clone();
        redact_resource_spec(*kind, &mut redacted);
        base_map.insert((kind.as_str(), slug.clone()), (*kind, redacted));
    }

    let mut target_map: BTreeMap<(&'static str, String), (TopologyResourceKind, Value)> =
        BTreeMap::new();
    for (kind, slug, spec) in target_resources {
        let mut redacted = spec.clone();
        redact_resource_spec(*kind, &mut redacted);
        target_map.insert((kind.as_str(), slug.clone()), (*kind, redacted));
    }

    let mut changes = Vec::new();
    let mut summary = DiffSummary::default();

    for ((kind_str, slug), (kind, before)) in &base_map {
        match target_map.get(&(*kind_str, slug.clone())) {
            None => {
                summary.removed += 1;
                changes.push(ResourceDiffItem {
                    kind: *kind,
                    slug: slug.clone(),
                    change: DiffChangeKind::Removed,
                    before: Some(before.clone()),
                    after: None,
                });
            }
            Some((_, after)) if before != after => {
                summary.modified += 1;
                changes.push(ResourceDiffItem {
                    kind: *kind,
                    slug: slug.clone(),
                    change: DiffChangeKind::Modified,
                    before: Some(before.clone()),
                    after: Some(after.clone()),
                });
            }
            Some(_) => {}
        }
    }

    for ((kind_str, slug), (kind, after)) in &target_map {
        if !base_map.contains_key(&(*kind_str, slug.clone())) {
            summary.added += 1;
            changes.push(ResourceDiffItem {
                kind: *kind,
                slug: slug.clone(),
                change: DiffChangeKind::Added,
                before: None,
                after: Some(after.clone()),
            });
        }
    }

    StructuredDiff { summary, changes }
}

/// Pure-Rust line-based LCS unified diff (`--- a/...`, `+++ b/...`, `@@ ... @@` with 3 context lines).
/// Returns an empty string when `base_text == target_text`.
pub fn unified_toml_diff(
    base_label: &str,
    target_label: &str,
    base_text: &str,
    target_text: &str,
) -> String {
    if base_text == target_text {
        return String::new();
    }

    let a: Vec<&str> = if base_text.is_empty() {
        Vec::new()
    } else {
        base_text.lines().collect()
    };
    let b: Vec<&str> = if target_text.is_empty() {
        Vec::new()
    } else {
        target_text.lines().collect()
    };

    let ops = lcs_diff_ops(&a, &b);
    if ops.iter().all(|op| matches!(op, DiffOp::Equal(_))) {
        return String::new();
    }

    const CONTEXT: usize = 3;
    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(_))).then_some(idx))
        .collect();
    if change_indices.is_empty() {
        return String::new();
    }

    // Group changes into hunks separated by > 2 * CONTEXT equal lines.
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    let mut start = change_indices[0].saturating_sub(CONTEXT);
    let mut end = (change_indices[0] + CONTEXT + 1).min(ops.len());
    for &idx in &change_indices[1..] {
        let next_start = idx.saturating_sub(CONTEXT);
        let next_end = (idx + CONTEXT + 1).min(ops.len());
        if next_start <= end {
            end = next_end;
        } else {
            hunks.push((start, end));
            start = next_start;
            end = next_end;
        }
    }
    hunks.push((start, end));

    // Precompute (a_line_1based, b_line_1based) BEFORE each op index.
    let mut a_pos = Vec::with_capacity(ops.len() + 1);
    let mut b_pos = Vec::with_capacity(ops.len() + 1);
    let (mut ai, mut bi) = (0usize, 0usize);
    for op in &ops {
        a_pos.push(ai);
        b_pos.push(bi);
        match op {
            DiffOp::Equal(_) => {
                ai += 1;
                bi += 1;
            }
            DiffOp::Delete(_) => ai += 1,
            DiffOp::Insert(_) => bi += 1,
        }
    }
    a_pos.push(ai);
    b_pos.push(bi);

    let mut out = String::new();
    let _ = writeln!(out, "--- {base_label}");
    let _ = writeln!(out, "+++ {target_label}");

    for (h_start, h_end) in hunks {
        let old_count = a_pos[h_end] - a_pos[h_start];
        let new_count = b_pos[h_end] - b_pos[h_start];
        let old_start = if old_count == 0 {
            a_pos[h_start]
        } else {
            a_pos[h_start] + 1
        };
        let new_start = if new_count == 0 {
            b_pos[h_start]
        } else {
            b_pos[h_start] + 1
        };
        let _ = writeln!(
            out,
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        );
        for op in &ops[h_start..h_end] {
            match op {
                DiffOp::Equal(line) => {
                    let _ = writeln!(out, " {line}");
                }
                DiffOp::Delete(line) => {
                    let _ = writeln!(out, "-{line}");
                }
                DiffOp::Insert(line) => {
                    let _ = writeln!(out, "+{line}");
                }
            }
        }
    }

    out
}

enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn lcs_diff_ops<'a>(a: &[&'a str], b: &[&'a str]) -> Vec<DiffOp<'a>> {
    // Trim common prefix and suffix to keep DP matrix minimal even for large TOML files.
    let mut prefix = 0;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < (a.len() - prefix)
        && suffix < (b.len() - prefix)
        && a[a.len() - 1 - suffix] == b[b.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let a_mid = &a[prefix..a.len() - suffix];
    let b_mid = &b[prefix..b.len() - suffix];

    let mut ops = Vec::with_capacity(a.len() + b.len());
    for line in &a[..prefix] {
        ops.push(DiffOp::Equal(line));
    }

    let m = a_mid.len();
    let n = b_mid.len();
    if m == 0 {
        for line in b_mid {
            ops.push(DiffOp::Insert(line));
        }
    } else if n == 0 {
        for line in a_mid {
            ops.push(DiffOp::Delete(line));
        }
    } else if m * n <= 4_000_000 {
        // Standard O(m*n) LCS DP table.
        let cols = n + 1;
        let mut dp = vec![0u32; (m + 1) * cols];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i * cols + j] = if a_mid[i] == b_mid[j] {
                    1 + dp[(i + 1) * cols + (j + 1)]
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < m && j < n {
            if a_mid[i] == b_mid[j] {
                ops.push(DiffOp::Equal(a_mid[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
                ops.push(DiffOp::Delete(a_mid[i]));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(b_mid[j]));
                j += 1;
            }
        }
        while i < m {
            ops.push(DiffOp::Delete(a_mid[i]));
            i += 1;
        }
        while j < n {
            ops.push(DiffOp::Insert(b_mid[j]));
            j += 1;
        }
    } else {
        // Fallback for extremely large diffs (> 2000x2000 changed lines): emit delete/insert block.
        for line in a_mid {
            ops.push(DiffOp::Delete(line));
        }
        for line in b_mid {
            ops.push(DiffOp::Insert(line));
        }
    }

    for line in &a[a.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }
    ops
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn redacts_inline_secrets_while_preserving_secret_and_env_refs() {
        let mut val = json!({
            "server": { "listen": "0.0.0.0:8080" },
            "plugins": [
                {
                    "name": "header-rewrite",
                    "config": {
                        "request_set": {
                            "x-vault": "secret:my-tok",
                            "x-env": "env:MY_ENV",
                            "authorization": "Bearer super-secret-raw"
                        }
                    }
                },
                {
                    "name": "bearer-auth",
                    "config": {
                        "tokens": ["raw-token-1", "secret:vault-tok", "env:BEARER_TOK"]
                    }
                }
            ]
        });

        redact_inline_secrets_preserving_refs(&mut val);
        assert_eq!(
            val["plugins"][0]["config"]["request_set"]["x-vault"],
            "secret:my-tok"
        );
        assert_eq!(
            val["plugins"][0]["config"]["request_set"]["x-env"],
            "env:MY_ENV"
        );
        assert_eq!(
            val["plugins"][0]["config"]["request_set"]["authorization"],
            "[REDACTED]"
        );
        assert_eq!(val["plugins"][1]["config"]["tokens"][0], "[REDACTED]");
        assert_eq!(val["plugins"][1]["config"]["tokens"][1], "secret:vault-tok");
        assert_eq!(val["plugins"][1]["config"]["tokens"][2], "env:BEARER_TOK");
    }

    #[test]
    fn unified_diff_generates_hunks_and_empty_for_identical() {
        let a = "line1\nline2\nline3\nline4\nline5\n";
        assert_eq!(unified_toml_diff("a/shunt.toml", "b/shunt.toml", a, a), "");

        let b = "line1\nline2\nchanged3\nline4\nline5\nline6\n";
        let diff = unified_toml_diff("a/shunt.toml", "b/shunt.toml", a, b);
        assert!(diff.contains("--- a/shunt.toml"));
        assert!(diff.contains("+++ b/shunt.toml"));
        assert!(diff.contains("-line3"));
        assert!(diff.contains("+changed3"));
        assert!(diff.contains("+line6"));

        let added = unified_toml_diff("a/shunt.toml", "b/shunt.toml", "", "a\nb\n");
        assert!(added.contains("@@ -0,0 +1,2 @@"));
        assert!(added.contains("+a"));
        assert!(added.contains("+b"));
    }

    #[test]
    fn structured_diff_detects_added_modified_removed_and_redacts() {
        let base = vec![
            (
                TopologyResourceKind::Upstream,
                "svc1".to_owned(),
                json!({ "name": "svc1", "endpoints": ["http://127.0.0.1:8001"] }),
            ),
            (
                TopologyResourceKind::Route,
                "old_r".to_owned(),
                json!({ "id": "old_r", "path_prefix": "/old", "upstream": "svc1" }),
            ),
        ];
        let target = vec![
            (
                TopologyResourceKind::Upstream,
                "svc1".to_owned(),
                json!({ "name": "svc1", "endpoints": ["http://127.0.0.1:8002"] }),
            ),
            (
                TopologyResourceKind::GlobalPlugin,
                "auth".to_owned(),
                json!({ "name": "bearer-auth", "config": { "tokens": ["raw-tok"] } }),
            ),
        ];

        let diff = compute_structured_diff(&base, &target);
        assert_eq!(diff.summary.added, 1);
        assert_eq!(diff.summary.removed, 1);
        assert_eq!(diff.summary.modified, 1);
        let added = diff
            .changes
            .iter()
            .find(|c| c.change == DiffChangeKind::Added)
            .unwrap();
        assert_eq!(
            added.after.as_ref().unwrap()["config"]["tokens"][0],
            "[REDACTED]"
        );
    }
}
