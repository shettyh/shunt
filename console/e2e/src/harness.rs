use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

use crate::client::ConsoleClient;

/// Raises the soft `RLIMIT_NOFILE` limit once per test-runner process so parallel
/// `--test-threads=32` runs on macOS (default soft limit `256`) do not exhaust FDs
/// (`EMFILE`) across concurrent Tokio runtimes, mock listeners, and spawned children.
#[cfg(unix)]
pub(crate) fn ensure_nofile_limit() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        const DESIRED_NOFILE: libc::rlim_t = 4096;
        // SAFETY: `rlim` is a POD C struct initialized before passing to `getrlimit`/`setrlimit`.
        unsafe {
            let mut rlim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) != 0 {
                return;
            }
            for target in [DESIRED_NOFILE, 2048, 1024] {
                let capped = if rlim.rlim_max == libc::RLIM_INFINITY {
                    target
                } else {
                    target.min(rlim.rlim_max)
                };
                if rlim.rlim_cur >= capped {
                    return;
                }
                let next = libc::rlimit {
                    rlim_cur: capped,
                    rlim_max: rlim.rlim_max,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &next) == 0 {
                    return;
                }
            }
        }
    });
}

#[cfg(not(unix))]
pub(crate) fn ensure_nofile_limit() {}

/// Resolves the `shunt-console` binary path via `SHUNT_CONSOLE_BIN` or relative build dir.
pub fn shunt_console_bin() -> PathBuf {
    let path = match std::env::var_os("SHUNT_CONSOLE_BIN") {
        Some(v) => PathBuf::from(v),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/debug/shunt-console"),
    };
    assert!(
        path.exists(),
        "shunt-console binary not found at `{}`. Run `cargo build --manifest-path console/Cargo.toml` first.",
        path.display()
    );
    path
}

/// Resolves the `shunt` binary path via `SHUNT_BIN` or relative build dir.
pub fn shunt_bin() -> PathBuf {
    let path = match std::env::var_os("SHUNT_BIN") {
        Some(v) => PathBuf::from(v),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/shunt"),
    };
    assert!(
        path.exists(),
        "shunt binary not found at `{}`. Run `cargo build --bin shunt` first.",
        path.display()
    );
    path
}

/// Allocates an available localhost TCP port while avoiding intra-process reuse across parallel threads.
pub fn alloc_port() -> u16 {
    ensure_nofile_limit();
    static RESERVED_PORTS: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    let reserved = RESERVED_PORTS.get_or_init(|| Mutex::new(HashSet::new()));
    let mut held = Vec::new();

    for _ in 0..64 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let port = listener.local_addr().expect("local_addr").port();
        let mut guard = reserved.lock().expect("port reservation lock");
        if guard.insert(port) {
            return port;
        }
        // Hold collided listener until we pick a distinct port so the OS doesn't immediately reissue it.
        held.push(listener);
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
    let port = listener.local_addr().expect("local_addr").port();
    let mut guard = reserved.lock().expect("port reservation lock");
    guard.clear();
    guard.insert(port);
    port
}

/// Isolated temporary workspace holding SQLite DB, node LKG cache dirs, and temp TOML files.
pub struct TestWorkspace {
    dir: TempDir,
}

impl TestWorkspace {
    pub fn new() -> Self {
        ensure_nofile_limit();
        let dir = TempDir::new().expect("create TempDir");
        Self { dir }
    }

    pub fn root(&self) -> &Path {
        self.dir.path()
    }

    pub fn db_path(&self) -> PathBuf {
        self.dir.path().join("console.db")
    }

    pub fn db_url(&self) -> String {
        format!("sqlite://{}", self.db_path().display())
    }

    pub fn cache_dir(&self, name: &str) -> PathBuf {
        let path = self.dir.path().join(format!("cache_{name}"));
        std::fs::create_dir_all(&path).expect("create cache dir");
        path
    }

    pub fn write_file(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::write(&path, contents).expect("write temp file");
        path
    }
}

impl Default for TestWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

fn spawn_log_drainer<R: std::io::Read + Send + 'static>(
    reader: R,
    buf: Arc<Mutex<String>>,
    label: &'static str,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut br = BufReader::new(reader);
        let mut line = String::new();
        loop {
            line.clear();
            match br.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let mut guard = buf.lock().expect("log lock");
                    if guard.len() > 2 * 1024 * 1024 {
                        let mut keep_from = guard.len() / 2;
                        while keep_from < guard.len() && !guard.is_char_boundary(keep_from) {
                            keep_from += 1;
                        }
                        let drained = guard.split_off(keep_from);
                        *guard = drained;
                    }
                    guard.push_str(label);
                    guard.push_str(&line);
                }
            }
        }
    })
}

fn send_sigterm_and_wait(child: &mut Child, timeout: Duration) {
    #[cfg(unix)]
    {
        let pid = child.id().to_string();
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(&pid)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Live `shunt-console serve` child process with guaranteed `Drop` cleanup.
pub struct ConsoleProcess {
    child: Child,
    base_url: String,
    db_path: PathBuf,
    db_url: String,
    master_key: Option<String>,
    logs: Arc<Mutex<String>>,
    _log_threads: Vec<JoinHandle<()>>,
}

impl ConsoleProcess {
    pub fn default_master_key() -> String {
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned()
    }

    pub async fn spawn_uninitialized(db_path: PathBuf, master_key: Option<String>) -> Self {
        Self::spawn_with_db(db_path, master_key, &[]).await
    }

    pub async fn spawn_with_db(
        db_path: PathBuf,
        master_key: Option<String>,
        extra_env: &[(&str, &str)],
    ) -> Self {
        ensure_nofile_limit();
        let bin = shunt_console_bin();
        let db_url = format!("sqlite://{}", db_path.display());

        let probe_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_millis(500))
            .timeout(Duration::from_millis(750))
            .build()
            .expect("probe reqwest client build");

        for attempt in 0..5 {
            let port = alloc_port();
            let listen = format!("127.0.0.1:{port}");
            let base_url = format!("http://{listen}");

            let mut cmd = Command::new(&bin);
            cmd.arg("serve")
                .arg("--listen")
                .arg(&listen)
                .arg("--db")
                .arg(&db_url)
                .arg("--public-url")
                .arg(&base_url)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            if let Some(ref key) = master_key {
                cmd.env("SHUNT_CONSOLE_MASTER_KEY", key);
            } else {
                cmd.env_remove("SHUNT_CONSOLE_MASTER_KEY");
            }
            for (k, v) in extra_env {
                cmd.env(k, v);
            }

            let mut child = cmd.spawn().expect("spawn shunt-console");
            let logs = Arc::new(Mutex::new(String::new()));
            let mut threads = Vec::new();
            if let Some(out) = child.stdout.take() {
                threads.push(spawn_log_drainer(out, Arc::clone(&logs), ""));
            }
            if let Some(err) = child.stderr.take() {
                threads.push(spawn_log_drainer(err, Arc::clone(&logs), ""));
            }

            let mut proc = Self {
                child,
                base_url: base_url.clone(),
                db_path: db_path.clone(),
                db_url: db_url.clone(),
                master_key: master_key.clone(),
                logs,
                _log_threads: threads,
            };

            let status_url = format!("{base_url}/api/v1/system/status");
            let expected_banner = format!("Console UI   : {base_url}");
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                if let Ok(Some(status)) = proc.child.try_wait()
                    && should_retry_console_early_exit(&mut proc, status, attempt)
                {
                    break;
                }

                if let Ok(resp) = probe_client.get(&status_url).send().await
                    && resp.status().is_success()
                {
                    if let Ok(Some(status)) = proc.child.try_wait()
                        && should_retry_console_early_exit(&mut proc, status, attempt)
                    {
                        break;
                    }
                    if proc.logs().contains(&expected_banner) {
                        return proc;
                    }
                }

                if Instant::now() >= deadline {
                    if let Ok(Some(status)) = proc.child.try_wait()
                        && should_retry_console_early_exit(&mut proc, status, attempt)
                    {
                        break;
                    }
                    let _ = proc.child.kill();
                    let _ = proc.child.wait();
                    for t in proc._log_threads.drain(..) {
                        let _ = t.join();
                    }
                    panic!(
                        "timed out waiting for shunt-console at {base_url};\nlogs:\n{}",
                        proc.logs()
                    );
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        }
        unreachable!("loop returns or panics on final attempt")
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn db_url(&self) -> &str {
        &self.db_url
    }

    pub fn master_key(&self) -> Option<&str> {
        self.master_key.as_deref()
    }

    pub fn logs(&self) -> String {
        self.logs.lock().expect("logs lock").clone()
    }

    pub fn stop(&mut self) {
        send_sigterm_and_wait(&mut self.child, Duration::from_secs(3));
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ConsoleProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn should_retry_console_early_exit(
    proc: &mut ConsoleProcess,
    status: ExitStatus,
    attempt: usize,
) -> bool {
    for t in proc._log_threads.drain(..) {
        let _ = t.join();
    }
    let logs_text = proc.logs();
    if attempt < 4 && logs_text.contains("Address already in use") {
        return true;
    }
    panic!("shunt-console exited early with {status};\nlogs:\n{logs_text}");
}

// =============================================================================
// One-shot CLI Runners
// =============================================================================

#[derive(Debug, Clone)]
pub struct CliOutput {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
pub struct BootstrapCliResult {
    pub output: CliOutput,
    pub bootstrap_token: String,
}

fn run_console_cli(args: &[&str], master_key: Option<&str>) -> CliOutput {
    ensure_nofile_limit();
    let bin = shunt_console_bin();
    let mut cmd = Command::new(&bin);
    cmd.args(args);
    cmd.env("RUST_LOG", "error");
    if let Some(k) = master_key {
        cmd.env("SHUNT_CONSOLE_MASTER_KEY", k);
    } else {
        cmd.env_remove("SHUNT_CONSOLE_MASTER_KEY");
    }
    let out = cmd.output().expect("execute shunt-console CLI");
    CliOutput {
        status: out.status,
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

pub fn run_console_migrate(db_url: &str, master_key: Option<&str>) -> CliOutput {
    run_console_cli(&["migrate", "--db", db_url], master_key)
}

pub fn run_console_bootstrap(
    db_url: &str,
    master_key: Option<&str>,
    email: &str,
    password: &str,
    org: &str,
    cluster: &str,
    import_toml: Option<&Path>,
) -> BootstrapCliResult {
    let mut args = vec![
        "bootstrap".to_owned(),
        "--db".to_owned(),
        db_url.to_owned(),
        "--email".to_owned(),
        email.to_owned(),
        "--password".to_owned(),
        password.to_owned(),
        "--org".to_owned(),
        org.to_owned(),
        "--cluster".to_owned(),
        cluster.to_owned(),
    ];
    if let Some(p) = import_toml {
        args.push("--import-toml".to_owned());
        args.push(p.display().to_string());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let output = run_console_cli(&arg_refs, master_key);
    assert!(
        output.status.success(),
        "shunt-console bootstrap failed: stdout={} stderr={}",
        output.stdout,
        output.stderr
    );
    let bootstrap_token = output
        .stdout
        .lines()
        .find_map(|line| {
            let (_, rhs) = line.split_once("Bootstrap Token")?;
            let (_, after_colon) = rhs.split_once(':')?;
            after_colon.split_whitespace().next().map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| {
            panic!(
                "failed to parse Bootstrap Token from CLI output:\n{}",
                output.stdout
            )
        });
    BootstrapCliResult {
        output,
        bootstrap_token,
    }
}

pub fn run_console_export(
    db_url: &str,
    master_key: Option<&str>,
    cluster: &str,
    revision: Option<u64>,
) -> CliOutput {
    let mut args = vec![
        "export".to_owned(),
        "--db".to_owned(),
        db_url.to_owned(),
        "--cluster".to_owned(),
        cluster.to_owned(),
    ];
    if let Some(rev) = revision {
        args.push("--revision".to_owned());
        args.push(rev.to_string());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_console_cli(&arg_refs, master_key)
}

pub fn run_console_audit_verify(db_url: &str, master_key: Option<&str>) -> CliOutput {
    run_console_cli(&["audit", "verify", "--db", db_url], master_key)
}

// =============================================================================
// Data-Plane `shunt run --control-plane ...` Child Process
// =============================================================================

#[derive(Debug, Clone)]
pub struct ShuntNodeOpts {
    pub control_plane_url: String,
    pub cluster: String,
    pub token: String,
    /// Explicit `--listen 127.0.0.1:<port>` (pass `None` to bind `127.0.0.1:0` and discover bound port from logs).
    pub proxy_port: Option<u16>,
    pub cache_dir: Option<PathBuf>,
    pub cache_key: Option<String>,
    pub node_labels: Option<String>,
    pub node_name: Option<String>,
    pub public_key_b64: Option<String>,
    pub insecure: bool,
    pub namespaces: Option<String>,
    pub extra_env: Vec<(String, String)>,
}

impl ShuntNodeOpts {
    pub fn new(
        control_plane_url: impl Into<String>,
        cluster: impl Into<String>,
        token: impl Into<String>,
    ) -> Self {
        Self {
            control_plane_url: control_plane_url.into(),
            cluster: cluster.into(),
            token: token.into(),
            proxy_port: None,
            cache_dir: None,
            cache_key: None,
            node_labels: None,
            node_name: None,
            public_key_b64: None,
            insecure: false,
            namespaces: None,
            extra_env: Vec::new(),
        }
    }
}

pub struct ShuntNodeProcess {
    child: Child,
    proxy_port: u16,
    logs: Arc<Mutex<String>>,
    _log_threads: Vec<JoinHandle<()>>,
}

impl ShuntNodeProcess {
    pub async fn spawn(opts: ShuntNodeOpts) -> Self {
        ensure_nofile_limit();
        let bin = shunt_bin();
        let listen_arg = match opts.proxy_port {
            Some(p) => format!("127.0.0.1:{p}"),
            None => "127.0.0.1:0".to_owned(),
        };

        let mut cmd = Command::new(&bin);
        cmd.arg("run")
            .arg("--control-plane")
            .arg(&opts.control_plane_url)
            .arg("--cluster")
            .arg(&opts.cluster)
            .arg("--token-env")
            .arg("SHUNT_NODE_TOKEN")
            .arg("--listen")
            .arg(&listen_arg)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if !opts.token.is_empty() {
            cmd.env("SHUNT_NODE_TOKEN", &opts.token);
        } else {
            cmd.env_remove("SHUNT_NODE_TOKEN");
        }
        if let Some(ref dir) = opts.cache_dir {
            cmd.arg("--cache-dir").arg(dir);
        }
        if let Some(ref key) = opts.cache_key {
            cmd.arg("--cache-key-env").arg("SHUNT_LKG_KEY");
            cmd.env("SHUNT_LKG_KEY", key);
        }
        if let Some(ref labels) = opts.node_labels {
            cmd.arg("--node-labels").arg(labels);
        }
        if let Some(ref name) = opts.node_name {
            cmd.arg("--node-name").arg(name);
        }
        if let Some(ref pk) = opts.public_key_b64 {
            cmd.arg("--control-plane-public-key").arg(pk);
        }
        if opts.insecure {
            cmd.arg("--control-plane-insecure");
        }
        if let Some(ref ns) = opts.namespaces {
            cmd.arg("--control-plane-namespaces").arg(ns);
        }
        cmd.env("RUST_LOG", "info");
        for (k, v) in &opts.extra_env {
            cmd.env(k, v);
        }

        let mut child = cmd.spawn().expect("spawn shunt");
        let logs = Arc::new(Mutex::new(String::new()));
        let mut threads = Vec::new();
        if let Some(out) = child.stdout.take() {
            threads.push(spawn_log_drainer(out, Arc::clone(&logs), ""));
        }
        if let Some(err) = child.stderr.take() {
            threads.push(spawn_log_drainer(err, Arc::clone(&logs), ""));
        }

        let deadline = Instant::now() + Duration::from_secs(15);
        let mut discovered_port = opts.proxy_port.filter(|p| *p != 0);
        let expects_info_log = !opts.extra_env.iter().any(|(k, _)| k == "RUST_LOG");
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                for t in threads.drain(..) {
                    let _ = t.join();
                }
                let dump = logs.lock().expect("logs lock").clone();
                panic!("shunt exited early with {status};\nlogs:\n{dump}");
            }
            let log_port = {
                let dump = logs.lock().expect("logs lock").clone();
                parse_bound_listen_port(&dump)
            };
            if discovered_port.is_none() {
                discovered_port = log_port;
            }
            let bind_confirmed = opts.proxy_port.filter(|p| *p != 0).is_none()
                || !expects_info_log
                || log_port == discovered_port;
            if bind_confirmed
                && let Some(port) = discovered_port
                && TcpStream::connect_timeout(
                    &SocketAddr::from(([127, 0, 0, 1], port)),
                    Duration::from_millis(100),
                )
                .is_ok()
            {
                if let Ok(Some(status)) = child.try_wait() {
                    for t in threads.drain(..) {
                        let _ = t.join();
                    }
                    let dump = logs.lock().expect("logs lock").clone();
                    panic!("shunt exited early with {status};\nlogs:\n{dump}");
                }
                return Self {
                    child,
                    proxy_port: port,
                    logs,
                    _log_threads: threads,
                };
            }
            if Instant::now() >= deadline {
                if let Ok(Some(status)) = child.try_wait() {
                    for t in threads.drain(..) {
                        let _ = t.join();
                    }
                    let dump = logs.lock().expect("logs lock").clone();
                    panic!("shunt exited early with {status};\nlogs:\n{dump}");
                }
                let _ = child.kill();
                let _ = child.wait();
                for t in threads.drain(..) {
                    let _ = t.join();
                }
                let dump = logs.lock().expect("logs lock").clone();
                panic!(
                    "timed out waiting for shunt proxy readiness (port={discovered_port:?});\nlogs:\n{dump}"
                );
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    pub fn proxy_port(&self) -> u16 {
        self.proxy_port
    }

    pub fn proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.proxy_port)
    }

    pub fn logs(&self) -> String {
        self.logs.lock().expect("logs lock").clone()
    }

    pub fn stop_gracefully(&mut self) {
        send_sigterm_and_wait(&mut self.child, Duration::from_secs(5));
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ShuntNodeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn parse_bound_listen_port(logs: &str) -> Option<u16> {
    // Strip ANSI escape sequences if any, then scan for `listen=127.0.0.1:<port>` or `listen=0.0.0.0:<port>`.
    let clean = strip_ansi(logs);
    for token in clean.split_whitespace() {
        let candidate = token
            .strip_prefix("listen=")
            .or_else(|| token.strip_prefix("listen:"));
        if let Some(addr_str) = candidate
            && let Ok(sa) = addr_str.trim_matches('"').parse::<SocketAddr>()
            && sa.port() != 0
        {
            return Some(sa.port());
        }
    }
    None
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c2 in chars.by_ref() {
                if c2.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

// =============================================================================
// BootstrappedCluster Convenience Fixture
// =============================================================================

pub struct BootstrappedCluster {
    pub workspace: TestWorkspace,
    pub console: ConsoleProcess,
    pub client: ConsoleClient,
    pub bootstrap_token: String,
    pub public_key_b64: String,
    pub org_slug: String,
    pub cluster_slug: String,
    pub cluster_id: String,
    pub org_id: String,
    pub admin_user_id: String,
}

impl BootstrappedCluster {
    pub async fn start(import_toml: Option<&str>) -> Self {
        Self::start_with_console_env(import_toml, &[]).await
    }

    pub async fn start_with_console_env(
        import_toml: Option<&str>,
        extra_env: &[(&str, &str)],
    ) -> Self {
        let workspace = TestWorkspace::new();
        let console = ConsoleProcess::spawn_with_db(
            workspace.db_path(),
            Some(ConsoleProcess::default_master_key()),
            extra_env,
        )
        .await;
        let client = ConsoleClient::new(console.base_url());
        let resp = client
            .post_json(
                "/api/v1/setup/bootstrap",
                &json!({
                    "admin_email": "admin@acme.test",
                    "admin_name": "Admin User",
                    "admin_password": "super-secret-password",
                    "org_slug": "acme",
                    "org_name": "Acme Corp",
                    "cluster_slug": "prod",
                    "cluster_name": "Production",
                    "environment": "production",
                    "import_toml": import_toml,
                    "auto_publish": true,
                }),
            )
            .await
            .expect("bootstrap request");
        resp.assert_status(reqwest::StatusCode::CREATED);
        let val = resp.value();
        let bootstrap_token = val["bootstrap_token"]["plaintext_token"]
            .as_str()
            .expect("bootstrap_token.plaintext_token")
            .to_owned();
        let cluster_id = val["cluster"]["id"]
            .as_str()
            .expect("cluster.id")
            .to_owned();
        let org_id = val["organization"]["id"]
            .as_str()
            .expect("organization.id")
            .to_owned();
        let admin_user_id = val["user"]["id"].as_str().expect("user.id").to_owned();

        let status = client
            .get("/api/v1/system/status")
            .await
            .expect("system status")
            .value();
        let public_key_b64 = status["public_key_b64"]
            .as_str()
            .expect("public_key_b64")
            .to_owned();

        Self {
            workspace,
            console,
            client,
            bootstrap_token,
            public_key_b64,
            org_slug: "acme".to_owned(),
            cluster_slug: "prod".to_owned(),
            cluster_id,
            org_id,
            admin_user_id,
        }
    }

    pub async fn create_bootstrap_token(
        &self,
        cluster_slug: &str,
        name: &str,
        default_labels: BTreeMap<String, String>,
        max_uses: Option<i64>,
        expires_in_hours: Option<i64>,
    ) -> Value {
        let resp = self
            .client
            .post_json(
                &format!("/api/v1/clusters/{cluster_slug}/bootstrap-tokens"),
                &json!({
                    "name": name,
                    "default_labels": default_labels,
                    "max_uses": max_uses,
                    "expires_in_hours": expires_in_hours,
                }),
            )
            .await
            .expect("create bootstrap token");
        resp.assert_status(reqwest::StatusCode::CREATED);
        resp.value()
    }

    pub async fn spawn_node(&self, mut opts: ShuntNodeOpts) -> ShuntNodeProcess {
        if opts.public_key_b64.is_none() {
            opts.public_key_b64 = Some(self.public_key_b64.clone());
        }
        ShuntNodeProcess::spawn(opts).await
    }

    pub async fn wait_for_nodes_matching<F>(
        &self,
        cluster_slug: &str,
        timeout: Duration,
        mut pred: F,
    ) -> Vec<Value>
    where
        F: FnMut(&[Value]) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            let resp = self
                .client
                .get(&format!("/api/v1/clusters/{cluster_slug}/nodes"))
                .await
                .expect("list nodes");
            resp.assert_status(reqwest::StatusCode::OK);
            let nodes = resp.value().as_array().expect("nodes array").clone();
            if pred(&nodes) {
                return nodes;
            }
            if Instant::now() >= deadline {
                panic!(
                    "timed out waiting for cluster `{cluster_slug}` nodes predicate; last={nodes:?}"
                );
            }
            tokio::time::sleep(Duration::from_millis(75)).await;
        }
    }
}

/// Polls an HTTP condition until predicate returns `Ok(Some(T))` or panics on timeout.
pub async fn poll_until<T, F, Fut>(timeout: Duration, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(val) = f().await {
            return val;
        }
        if Instant::now() >= deadline {
            panic!("poll_until timed out after {:?}", timeout);
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::ensure_nofile_limit;

    #[test]
    fn ensure_nofile_limit_raises_soft_limit_above_default_256() {
        ensure_nofile_limit();
        // SAFETY: `rlim` is a POD C struct initialized before passing to `getrlimit`.
        let rlim = unsafe {
            let mut rlim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim), 0);
            rlim
        };
        let min_expected = if rlim.rlim_max == libc::RLIM_INFINITY {
            1024
        } else {
            1024.min(rlim.rlim_max)
        };
        assert!(
            rlim.rlim_cur >= min_expected,
            "expected rlim_cur ({}) >= {min_expected} (rlim_max={})",
            rlim.rlim_cur,
            rlim.rlim_max
        );
    }
}
