use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use shunt_engine::ServerReloader;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::compiler::{SnapshotCompiler, SnapshotInspect};
use crate::error::ConfigError;
use crate::provider::ConfigProvider;

/// Coordinates synchronous atomic reloads from a [`ConfigProvider`] into a running gateway.
///
/// Serializes reload attempts with a mutex so concurrent file-watch events and `POST /reload`
/// calls never race or swap an older snapshot over a newer one.
pub struct ReloadController {
    provider: Arc<dyn ConfigProvider>,
    compiler: Arc<SnapshotCompiler>,
    reloader: ServerReloader,
    inspect: Arc<ArcSwap<SnapshotInspect>>,
    pin_trace_enabled: bool,
    reload_lock: Mutex<()>,
}

impl ReloadController {
    pub fn new(
        provider: Arc<dyn ConfigProvider>,
        compiler: Arc<SnapshotCompiler>,
        reloader: ServerReloader,
        initial_inspect: SnapshotInspect,
    ) -> Self {
        let pin_trace_enabled =
            reloader.is_trace_enabled() && initial_inspect.telemetry_backend == "disabled";
        Self {
            provider,
            compiler,
            reloader,
            inspect: Arc::new(ArcSwap::from_pointee(initial_inspect)),
            pin_trace_enabled,
            reload_lock: Mutex::new(()),
        }
    }

    /// Pins per-hook microsecond timing capture on (e.g., for `dev` or `--ui` mode) even when
    /// `[telemetry]` is disabled or reloaded off.
    pub fn with_pinned_trace_enabled(mut self, pinned: bool) -> Self {
        self.pin_trace_enabled = pinned;
        if pinned {
            self.reloader.set_trace_enabled(true);
        }
        self
    }

    /// Returns the redacted inspection view of the currently active snapshot.
    pub fn current_inspect(&self) -> Arc<SnapshotInspect> {
        self.inspect.load_full()
    }

    /// Returns the currently active compiled [`shunt_engine::GatewaySnapshot`].
    pub fn current_snapshot(&self) -> Arc<shunt_engine::GatewaySnapshot> {
        self.reloader.current_snapshot()
    }

    /// Synchronously loads, validates, compiles, and atomically swaps in the latest snapshot.
    ///
    /// On error, the last-known-good snapshot and TLS certs remain active untouched.
    pub fn reload(&self) -> Result<SnapshotInspect, ConfigError> {
        let _guard = self
            .reload_lock
            .lock()
            .expect("ReloadController lock poisoned");

        let loaded = self.provider.load()?;
        let bundle = self.compiler.compile(&loaded)?;

        if let Some(certs) = bundle.cert_store {
            self.reloader.reload_tls(certs);
            self.reloader
                .reload_client_auth(bundle.client_auth.as_ref())
                .map_err(|e| ConfigError::Tls(e.to_string()))?;
        }
        self.reloader.swap_snapshot(bundle.snapshot);
        self.reloader.set_trace_enabled(
            self.pin_trace_enabled || self.compiler.runtime_registry().has_active_telemetry(),
        );
        self.inspect.store(Arc::new(bundle.inspect.clone()));

        info!(
            version = bundle.inspect.version,
            digest = %bundle.inspect.digest,
            routes = bundle.inspect.routes.len(),
            upstreams = bundle.inspect.upstreams.len(),
            "reloaded gateway snapshot"
        );

        Ok(bundle.inspect)
    }
}

/// Handle keeping the background config file watcher alive. Dropping it stops watching.
pub struct ConfigWatcherHandle {
    _watcher: RecommendedWatcher,
    task: tokio::task::JoinHandle<()>,
}

impl ConfigWatcherHandle {
    pub fn stop(self) {
        self.task.abort();
    }
}

/// Starts a debounced file watcher on `watched_files` (watches parent directories so
/// atomic editor save/rename patterns are detected reliably).
pub fn start_file_watcher(
    watched_files: Vec<PathBuf>,
    controller: Arc<ReloadController>,
    debounce: Duration,
) -> Result<ConfigWatcherHandle, ConfigError> {
    let canonical_targets: HashSet<PathBuf> = watched_files
        .iter()
        .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();
    let target_filenames: HashSet<std::ffi::OsString> = watched_files
        .iter()
        .filter_map(|p| p.file_name().map(ToOwned::to_owned))
        .collect();

    let (tx, mut rx) = mpsc::channel::<()>(16);

    let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
        if let Ok(event) = res {
            let interesting_kind = matches!(
                event.kind,
                EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_)
            );
            if !interesting_kind {
                return;
            }
            let matches_target = event.paths.iter().any(|p| {
                let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
                canonical_targets.contains(&canon)
                    || p.file_name()
                        .map(|n| target_filenames.contains(n))
                        .unwrap_or(false)
            });
            if matches_target {
                let _ = tx.try_send(());
            }
        }
    })
    .map_err(|e| ConfigError::Watcher(e.to_string()))?;

    let mut watched_dirs = HashSet::new();
    for file in &watched_files {
        let dir = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        if watched_dirs.insert(dir.clone()) {
            watcher
                .watch(&dir, RecursiveMode::NonRecursive)
                .map_err(|e| ConfigError::Watcher(format!("watch `{}`: {e}", dir.display())))?;
        }
    }

    let task = tokio::spawn(async move {
        while rx.recv().await.is_some() {
            // Debounce rapid bursts of filesystem events (e.g. truncate + write + rename).
            tokio::time::sleep(debounce).await;
            while rx.try_recv().is_ok() {}

            if let Err(err) = controller.reload() {
                warn!(error = %err, "hot reload failed; keeping last-known-good snapshot");
            }
        }
    });

    Ok(ConfigWatcherHandle {
        _watcher: watcher,
        task,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::RwLock;

    use shunt_engine::{GatewayServer, RuntimeRegistry};
    use shunt_plugin_sdk::PluginRegistry;
    use shunt_plugins::{PrometheusMetrics, register_builtin_plugins};

    use super::*;
    use crate::provider::{InlineConfigProvider, LoadedConfig};

    struct MutableProvider(Arc<RwLock<String>>);

    impl ConfigProvider for MutableProvider {
        fn source_name(&self) -> String {
            "mutable.toml".to_owned()
        }

        fn load(&self) -> Result<LoadedConfig, ConfigError> {
            let src = self.0.read().expect("lock").clone();
            InlineConfigProvider::from_toml("mutable.toml", src).load()
        }
    }

    fn cfg_with_telemetry(enabled: bool) -> String {
        let tel_block = if enabled {
            r#"
[telemetry]
enabled = true
endpoint = "/ingest/v1/traces"

[[plugins]]
name = "otel-trace"
"#
        } else {
            ""
        };
        format!(
            r#"
[server]
listen = "127.0.0.1:0"
[admin]
enabled = false
{tel_block}
[[upstreams]]
name = "up"
endpoints = ["http://127.0.0.1:8080"]
[[routes]]
id = "r1"
path_prefix = "/"
upstream = "up"
"#
        )
    }

    #[tokio::test]
    async fn reload_controller_toggles_trace_enabled_with_telemetry_and_honors_pin() {
        let toml_src = Arc::new(RwLock::new(cfg_with_telemetry(false)));
        let provider: Arc<dyn ConfigProvider> = Arc::new(MutableProvider(Arc::clone(&toml_src)));

        let mut reg = PluginRegistry::new();
        register_builtin_plugins(&mut reg, Arc::new(PrometheusMetrics::new()));
        let runtime = Arc::new(RuntimeRegistry::new());
        let compiler = Arc::new(SnapshotCompiler::new(Arc::new(reg), Arc::clone(&runtime)));

        let initial_bundle = compiler.compile(&provider.load().unwrap()).unwrap();
        let gw = GatewayServer::new(initial_bundle.snapshot)
            .with_trace_enabled(runtime.has_active_telemetry())
            .bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let reloader = gw.reloader();
        assert!(!reloader.is_trace_enabled());

        let ctrl = ReloadController::new(
            Arc::clone(&provider),
            Arc::clone(&compiler),
            reloader.clone(),
            initial_bundle.inspect,
        );

        // Reload with telemetry enabled -> trace_enabled becomes true
        *toml_src.write().unwrap() = cfg_with_telemetry(true);
        ctrl.reload().unwrap();
        assert!(runtime.has_active_telemetry());
        assert!(reloader.is_trace_enabled());

        // Reload with telemetry disabled -> trace_enabled returns to false
        *toml_src.write().unwrap() = cfg_with_telemetry(false);
        ctrl.reload().unwrap();
        assert!(!runtime.has_active_telemetry());
        assert!(!reloader.is_trace_enabled());

        // When pinned (e.g., dev_mode or --ui), trace_enabled stays true even without telemetry
        let pinned_ctrl = ctrl.with_pinned_trace_enabled(true);
        assert!(reloader.is_trace_enabled());
        pinned_ctrl.reload().unwrap();
        assert!(reloader.is_trace_enabled());

        gw.shutdown().await;
    }
}
