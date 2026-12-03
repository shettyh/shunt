import { ChildProcess, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http, { IncomingHttpHeaders, IncomingMessage, Server, ServerResponse } from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ConsoleMessage, Page, Response as PwResponse, expect } from '@playwright/test';

const HELPERS_DIR = path.dirname(fileURLToPath(import.meta.url));
const BROWSER_DIR = path.resolve(HELPERS_DIR, '..');
const REPO_ROOT = path.resolve(BROWSER_DIR, '../../..');
const TMP_BASE_DIR = path.join(BROWSER_DIR, '.tmp-clusters');

export function resolveConsoleBin(): string {
  const bin =
    process.env.SHUNT_CONSOLE_BIN || path.join(REPO_ROOT, 'console/target/debug/shunt-console');
  fs.accessSync(bin, fs.constants.X_OK);
  return bin;
}

export function resolveShuntBin(): string {
  const bin = process.env.SHUNT_BIN || path.join(REPO_ROOT, 'target/debug/shunt');
  fs.accessSync(bin, fs.constants.X_OK);
  return bin;
}

export async function getFreePort(): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Failed to resolve ephemeral TCP port')));
        return;
      }
      const { port } = addr;
      srv.close((err) => {
        if (err) reject(err);
        else resolve(port);
      });
    });
  });
}

async function terminateProcess(proc: ChildProcess, timeoutMs = 3_000): Promise<void> {
  if (proc.exitCode !== null || proc.signalCode !== null) {
    return;
  }

  await new Promise<void>((resolve) => {
    let settled = false;
    const finish = () => {
      if (!settled) {
        settled = true;
        clearTimeout(killTimer);
        resolve();
      }
    };

    proc.once('exit', finish);

    try {
      proc.kill('SIGTERM');
    } catch {
      finish();
      return;
    }

    const killTimer = setTimeout(() => {
      try {
        proc.kill('SIGKILL');
      } catch {
        // ignore if already exited
      }
      finish();
    }, timeoutMs);
  });
}

const activeClusters = new Set<ConsoleCluster>();
let cleanupHooksInstalled = false;

function installCleanupHooks(): void {
  if (cleanupHooksInstalled) return;
  cleanupHooksInstalled = true;

  const cleanupAllSync = () => {
    for (const cluster of activeClusters) {
      cluster.forceKillSync();
    }
  };

  process.once('exit', cleanupAllSync);
  for (const sig of ['SIGINT', 'SIGTERM'] as const) {
    process.on(sig, () => {
      cleanupAllSync();
      process.exit(1);
    });
  }
}

export interface SpawnNodeOptions {
  clusterSlug: string;
  token: string;
  nodeName: string;
  labels?: Record<string, string>;
  cacheDir?: string;
  env?: Record<string, string>;
  waitForSync?: boolean;
  adminCookie?: string;
  extraArgs?: string[];
}

export interface ManagedNode {
  name: string;
  process: ChildProcess;
  proxyUrl: string;
  adminUrl: string | null;
  cacheDir: string;
  logs: string[];
  stop(): Promise<void>;
}

export interface BootstrapApiOptions {
  email?: string;
  name?: string;
  password?: string;
  orgSlug?: string;
  orgName?: string;
  clusterSlug?: string;
  clusterName?: string;
  environment?: 'production' | 'staging' | 'development';
  importToml?: string;
  autoPublish?: boolean;
}

export interface BootstrapApiResult {
  cookieHeader: string;
  orgSlug: string;
  clusterSlug: string;
  bootstrapToken: string;
  sessionToken: string;
}

export class ConsoleCluster {
  readonly tmpDir: string;
  readonly dbPath: string;
  readonly dbUrl: string;
  readonly baseUrl: string;
  readonly port: number;
  readonly consoleLogs: string[] = [];

  private consoleProc: ChildProcess | null = null;
  private readonly nodes: ManagedNode[] = [];
  private readonly servers: Server[] = [];

  private constructor(tmpDir: string, port: number) {
    this.tmpDir = tmpDir;
    this.dbPath = path.join(tmpDir, 'console.db');
    this.dbUrl = `sqlite://${this.dbPath}`;
    this.port = port;
    this.baseUrl = `http://127.0.0.1:${port}`;
  }

  static async start(opts?: {
    masterKeyHex?: string;
    devCors?: boolean;
    extraEnv?: Record<string, string>;
  }): Promise<ConsoleCluster> {
    installCleanupHooks();
    fs.mkdirSync(TMP_BASE_DIR, { recursive: true });
    const tmpDir = fs.mkdtempSync(path.join(TMP_BASE_DIR, 'shunt-pw-'));
    const port = await getFreePort();
    const cluster = new ConsoleCluster(tmpDir, port);
    activeClusters.add(cluster);

    const args = [
      'serve',
      '--listen',
      `127.0.0.1:${port}`,
      '--db',
      cluster.dbUrl,
      '--public-url',
      cluster.baseUrl,
    ];
    if (opts?.devCors) {
      args.push('--dev-cors');
    }

    const env: NodeJS.ProcessEnv = {
      ...process.env,
      RUST_LOG: process.env.RUST_LOG || 'info,sqlx=warn',
      ...(opts?.masterKeyHex ? { SHUNT_CONSOLE_MASTER_KEY: opts.masterKeyHex } : {}),
      ...(opts?.extraEnv || {}),
    };

    try {
      const proc = spawn(resolveConsoleBin(), args, {
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      cluster.consoleProc = proc;
      proc.stdout?.on('data', (d: Buffer) => {
        cluster.consoleLogs.push(d.toString('utf8'));
      });
      proc.stderr?.on('data', (d: Buffer) => {
        cluster.consoleLogs.push(d.toString('utf8'));
      });

      await cluster.waitForHttpReady(`${cluster.baseUrl}/api/v1/system/status`, proc);
      return cluster;
    } catch (err) {
      await cluster.stop();
      throw err;
    }
  }

  private async waitForHttpReady(
    url: string,
    proc: ChildProcess,
    timeoutMs = 15_000,
  ): Promise<void> {
    const start = Date.now();
    let earlyExitError: Error | null = null;

    const onExit = (code: number | null, sig: NodeJS.Signals | null) => {
      earlyExitError = new Error(
        `shunt-console exited early (code=${code}, sig=${sig}).\nLogs:\n${this.consoleLogs.join('')}`,
      );
    };
    proc.once('exit', onExit);

    try {
      while (Date.now() - start < timeoutMs) {
        if (earlyExitError) throw earlyExitError;
        try {
          const resp = await fetch(url);
          if (resp.ok) {
            return;
          }
        } catch {
          // keep polling until deadline
        }
        await new Promise((r) => setTimeout(r, 100));
      }
      throw new Error(
        `Timed out waiting for shunt-console at ${url} after ${timeoutMs}ms.\nLogs:\n${this.consoleLogs.join('')}`,
      );
    } finally {
      proc.off('exit', onExit);
    }
  }

  async bootstrapApi(opts?: BootstrapApiOptions): Promise<BootstrapApiResult> {
    const email = opts?.email ?? 'admin@shunt.local';
    const name = opts?.name ?? 'Platform Admin';
    const password = opts?.password ?? 'Password123!';
    const orgSlug = opts?.orgSlug ?? 'acme-eng';
    const orgName = opts?.orgName ?? 'Acme Engineering';
    const clusterSlug = opts?.clusterSlug ?? 'prod-us';
    const clusterName = opts?.clusterName ?? 'Production US';
    const environment = opts?.environment ?? 'production';

    const defaultEphemeralToml =
      opts?.importToml ??
      [
        '[server]',
        'listen = "127.0.0.1:0"',
        'drain_timeout_ms = 5000',
        '',
        '[admin]',
        'enabled = true',
        'listen = "127.0.0.1:0"',
        'ui = false',
        '',
        '[[plugins]]',
        'name = "request-id"',
        '',
        '[[plugins]]',
        'name = "metrics"',
      ].join('\n');

    const res = await fetch(`${this.baseUrl}/api/v1/setup/bootstrap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        admin_email: email,
        admin_name: name,
        admin_password: password,
        org_slug: orgSlug,
        org_name: orgName,
        cluster_slug: clusterSlug,
        cluster_name: clusterName,
        environment,
        import_toml: defaultEphemeralToml,
        auto_publish: opts?.autoPublish ?? true,
      }),
    });

    if (!res.ok) {
      throw new Error(`Bootstrap failed (${res.status}): ${await res.text()}`);
    }

    const setCookie = res.headers.get('set-cookie') || '';
    const cookieMatch = /shunt_console_session=[^;]+/.exec(setCookie);
    const body = (await res.json()) as {
      bootstrap_token: { plaintext_token: string };
      session_token: string;
    };

    return {
      cookieHeader: cookieMatch ? cookieMatch[0] : `shunt_console_session=${body.session_token}`,
      orgSlug,
      clusterSlug,
      bootstrapToken: body.bootstrap_token.plaintext_token,
      sessionToken: body.session_token,
    };
  }

  async spawnNode(opts: SpawnNodeOptions): Promise<ManagedNode> {
    const cacheDir = opts.cacheDir ?? fs.mkdtempSync(path.join(this.tmpDir, 'node-cache-'));
    const labelStr = opts.labels
      ? Object.entries(opts.labels)
          .map(([k, v]) => `${k}=${v}`)
          .join(',')
      : 'ring=stable';

    const args = [
      'run',
      '--control-plane',
      this.baseUrl,
      '--cluster',
      opts.clusterSlug,
      '--token-env',
      'SHUNT_NODE_TOKEN',
      '--cache-dir',
      cacheDir,
      '--node-name',
      opts.nodeName,
      '--node-labels',
      labelStr,
      '--listen',
      '127.0.0.1:0',
      ...(opts.extraArgs || []),
    ];

    const proc = spawn(resolveShuntBin(), args, {
      env: {
        ...process.env,
        RUST_LOG: process.env.RUST_LOG || 'info',
        SHUNT_NODE_TOKEN: opts.token,
        ...(opts.env || {}),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const logs: string[] = [];
    let resolvedProxy = '';
    let resolvedAdmin: string | null = null;

    try {
      await new Promise<void>((resolve, reject) => {
        const deadline = setTimeout(() => {
          reject(
            new Error(
              `Timed out waiting for shunt node "${opts.nodeName}" ready log.\nLogs:\n${logs.join('')}`,
            ),
          );
        }, 20_000);

        const onChunk = (chunk: Buffer) => {
          const text = chunk.toString('utf8');
          logs.push(text);
          const stripped = logs.join('').replace(/\x1b\[[0-9;]*m/g, '');
          const listenMatch = /listen=(127\.0\.0\.1:\d+)/.exec(stripped);
          const adminMatch = /admin=(127\.0\.0\.1:\d+)/.exec(stripped);
          if (listenMatch && stripped.includes('shunt gateway ready')) {
            resolvedProxy = `http://${listenMatch[1]}`;
            resolvedAdmin = adminMatch ? `http://${adminMatch[1]}` : null;
            clearTimeout(deadline);
            proc.off('exit', onExit);
            resolve();
          }
        };

        const onExit = (code: number | null, sig: NodeJS.Signals | null) => {
          clearTimeout(deadline);
          reject(
            new Error(
              `shunt node "${opts.nodeName}" exited early (code=${code}, sig=${sig}).\nLogs:\n${logs.join('')}`,
            ),
          );
        };

        proc.stdout?.on('data', onChunk);
        proc.stderr?.on('data', onChunk);
        proc.once('exit', onExit);
      });
    } catch (err) {
      await terminateProcess(proc);
      throw err;
    }

    const managed: ManagedNode = {
      name: opts.nodeName,
      process: proc,
      proxyUrl: resolvedProxy,
      adminUrl: resolvedAdmin,
      cacheDir,
      logs,
      stop: () => terminateProcess(proc),
    };
    this.nodes.push(managed);

    if (opts.waitForSync && opts.adminCookie) {
      await this.waitForNodeStatus(opts.clusterSlug, opts.nodeName, 'synced', opts.adminCookie);
    }

    return managed;
  }

  async waitForNodeStatus(
    clusterSlug: string,
    nodeName: string,
    expectedStatus: string,
    cookieHeader: string,
    timeoutMs = 15_000,
  ): Promise<void> {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const resp = await fetch(`${this.baseUrl}/api/v1/clusters/${clusterSlug}/nodes`, {
        headers: { Cookie: cookieHeader },
      });
      if (resp.ok) {
        const nodes = (await resp.json()) as Array<{ name: string; status: string }>;
        if (nodes.some((n) => n.name === nodeName && n.status === expectedStatus)) {
          return;
        }
      }
      await new Promise((r) => setTimeout(r, 250));
    }
    throw new Error(
      `Node "${nodeName}" did not reach status "${expectedStatus}" within ${timeoutMs}ms`,
    );
  }

  async stopConsoleOnly(): Promise<void> {
    if (this.consoleProc) {
      await terminateProcess(this.consoleProc);
      this.consoleProc = null;
    }
  }

  async restartConsole(opts?: { masterKeyHex?: string; devCors?: boolean }): Promise<void> {
    if (this.consoleProc) return;
    const args = [
      'serve',
      '--listen',
      `127.0.0.1:${this.port}`,
      '--db',
      this.dbUrl,
      '--public-url',
      this.baseUrl,
    ];
    if (opts?.devCors) args.push('--dev-cors');

    const proc = spawn(resolveConsoleBin(), args, {
      env: {
        ...process.env,
        RUST_LOG: process.env.RUST_LOG || 'info,sqlx=warn',
        ...(opts?.masterKeyHex ? { SHUNT_CONSOLE_MASTER_KEY: opts.masterKeyHex } : {}),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    this.consoleProc = proc;
    proc.stdout?.on('data', (d: Buffer) => this.consoleLogs.push(d.toString('utf8')));
    proc.stderr?.on('data', (d: Buffer) => this.consoleLogs.push(d.toString('utf8')));
    await this.waitForHttpReady(`${this.baseUrl}/api/v1/system/status`, proc);
  }

  trackServer(srv: Server): void {
    this.servers.push(srv);
  }

  async stop(): Promise<void> {
    try {
      await Promise.allSettled(this.nodes.map((n) => n.stop()));
      if (this.consoleProc) {
        await terminateProcess(this.consoleProc);
        this.consoleProc = null;
      }
      await Promise.allSettled(
        this.servers.map(
          (srv) =>
            new Promise<void>((resolve) => {
              srv.close(() => resolve());
            }),
        ),
      );
      fs.rmSync(this.tmpDir, { recursive: true, force: true });
    } finally {
      activeClusters.delete(this);
    }
  }

  forceKillSync(): void {
    for (const node of this.nodes) {
      try {
        node.process.kill('SIGKILL');
      } catch {
        // ignore
      }
    }
    if (this.consoleProc) {
      try {
        this.consoleProc.kill('SIGKILL');
      } catch {
        // ignore
      }
    }
    for (const srv of this.servers) {
      try {
        srv.close();
      } catch {
        // ignore
      }
    }
    try {
      fs.rmSync(this.tmpDir, { recursive: true, force: true });
    } catch {
      // ignore
    }
  }
}

// =============================================================================
// Mock Upstream Servers (HTTP Echo, LLM OpenAI+Anthropic, MCP JSON-RPC 2.0)
// =============================================================================

export interface CapturedRequest {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
  bodyText: string;
}

async function readRequestBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function listenEphemeral(server: Server): Promise<{ port: number; url: string }> {
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Failed to obtain ephemeral server address');
  }
  return { port: addr.port, url: `http://127.0.0.1:${addr.port}` };
}

export interface MockHttpEchoServer {
  url: string;
  port: number;
  requests: CapturedRequest[];
  setNextStatus(status: number | null): void;
  reset(): void;
  close(): Promise<void>;
}

export async function startMockHttpEcho(): Promise<MockHttpEchoServer> {
  const requests: CapturedRequest[] = [];
  let nextStatus: number | null = null;

  const srv = http.createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const bodyText = await readRequestBody(req);
    const captured: CapturedRequest = {
      method: req.method || 'GET',
      url: req.url || '/',
      headers: { ...req.headers },
      bodyText,
    };
    requests.push(captured);

    const headerOverride = req.headers['x-mock-status'];
    const overrideNum =
      typeof headerOverride === 'string' && /^\d+$/.test(headerOverride)
        ? Number(headerOverride)
        : null;
    const status = overrideNum ?? nextStatus ?? 200;
    if (nextStatus !== null) {
      nextStatus = null;
    }

    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json');
    res.end(
      JSON.stringify({
        ok: status < 400,
        method: captured.method,
        path: captured.url,
        headers: captured.headers,
        body: captured.bodyText,
      }),
    );
  });

  const { port, url } = await listenEphemeral(srv);
  return {
    url,
    port,
    requests,
    setNextStatus(status: number | null) {
      nextStatus = status;
    },
    reset() {
      requests.length = 0;
      nextStatus = null;
    },
    close() {
      return new Promise<void>((resolve) => srv.close(() => resolve()));
    },
  };
}

export interface MockLlmServer {
  url: string;
  port: number;
  requests: CapturedRequest[];
  setFailureCount(count: number, status?: number): void;
  reset(): void;
  close(): Promise<void>;
}

export async function startMockLlmServer(): Promise<MockLlmServer> {
  const requests: CapturedRequest[] = [];
  let remainingFailures = 0;
  let failureStatus = 429;

  const srv = http.createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const bodyText = await readRequestBody(req);
    const captured: CapturedRequest = {
      method: req.method || 'POST',
      url: req.url || '/',
      headers: { ...req.headers },
      bodyText,
    };
    requests.push(captured);

    if (remainingFailures > 0) {
      remainingFailures -= 1;
      res.statusCode = failureStatus;
      res.setHeader('Content-Type', 'application/json');
      if (failureStatus === 429) {
        res.setHeader('Retry-After', '1');
      }
      res.end(
        JSON.stringify({
          error: {
            message: `Injected upstream error (${failureStatus})`,
            type: 'upstream_injected_error',
          },
        }),
      );
      return;
    }

    let parsedBody: { model?: string; stream?: boolean } = {};
    try {
      parsedBody = JSON.parse(bodyText || '{}') as { model?: string; stream?: boolean };
    } catch {
      parsedBody = {};
    }
    const model = parsedBody.model || 'gpt-4o';
    const isStream = Boolean(parsedBody.stream);
    const reqUrl = req.url || '';

    if (reqUrl.includes('/v1/messages')) {
      if (isStream) {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/event-stream');
        res.write(
          `event: message_start\ndata: ${JSON.stringify({
            type: 'message_start',
            message: {
              id: 'msg_mock_1',
              type: 'message',
              role: 'assistant',
              model,
              usage: { input_tokens: 100, output_tokens: 0 },
            },
          })}\n\n`,
        );
        res.write(
          `event: content_block_delta\ndata: ${JSON.stringify({
            type: 'content_block_delta',
            index: 0,
            delta: { type: 'text_delta', text: 'mock-anthropic-stream-ok' },
          })}\n\n`,
        );
        res.write(
          `event: message_delta\ndata: ${JSON.stringify({
            type: 'message_delta',
            delta: { stop_reason: 'end_turn' },
            usage: { output_tokens: 30 },
          })}\n\n`,
        );
        res.end(`event: message_stop\ndata: {"type":"message_stop"}\n\n`);
        return;
      }

      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.end(
        JSON.stringify({
          id: 'msg_mock_1',
          type: 'message',
          role: 'assistant',
          model,
          content: [{ type: 'text', text: 'mock-anthropic-ok' }],
          stop_reason: 'end_turn',
          usage: { input_tokens: 100, output_tokens: 30 },
        }),
      );
      return;
    }

    if (isStream) {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/event-stream');
      res.write(
        `data: ${JSON.stringify({
          id: 'chatcmpl-mock-1',
          object: 'chat.completion.chunk',
          model,
          choices: [{ index: 0, delta: { content: 'mock-' }, finish_reason: null }],
        })}\n\n`,
      );
      res.write(
        `data: ${JSON.stringify({
          id: 'chatcmpl-mock-1',
          object: 'chat.completion.chunk',
          model,
          choices: [{ index: 0, delta: { content: 'stream-ok' }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 120, completion_tokens: 40, total_tokens: 160 },
        })}\n\n`,
      );
      res.end('data: [DONE]\n\n');
      return;
    }

    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/json');
    res.end(
      JSON.stringify({
        id: 'chatcmpl-mock-1',
        object: 'chat.completion',
        model,
        choices: [
          {
            index: 0,
            message: { role: 'assistant', content: 'mock-openai-ok' },
            finish_reason: 'stop',
          },
        ],
        usage: { prompt_tokens: 120, completion_tokens: 40, total_tokens: 160 },
      }),
    );
  });

  const { port, url } = await listenEphemeral(srv);
  return {
    url,
    port,
    requests,
    setFailureCount(count: number, status = 429) {
      remainingFailures = count;
      failureStatus = status;
    },
    reset() {
      requests.length = 0;
      remainingFailures = 0;
      failureStatus = 429;
    },
    close() {
      return new Promise<void>((resolve) => srv.close(() => resolve()));
    },
  };
}

export interface McpToolDef {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
}

export interface McpResourceDef {
  uri: string;
  name: string;
  mimeType?: string;
}

export interface McpPromptDef {
  name: string;
  description?: string;
}

export interface MockMcpServerOptions {
  stateful?: boolean;
  serverName?: string;
  tools: McpToolDef[];
  resources?: McpResourceDef[];
  prompts?: McpPromptDef[];
  onToolCall?: (
    name: string,
    args: Record<string, unknown>,
    headers: IncomingHttpHeaders,
  ) => unknown;
}

export interface MockMcpServer {
  url: string;
  port: number;
  requests: CapturedRequest[];
  sessions: Set<string>;
  lastHeaders: IncomingHttpHeaders | null;
  reset(): void;
  close(): Promise<void>;
}

export async function startMockMcpServer(opts: MockMcpServerOptions): Promise<MockMcpServer> {
  const requests: CapturedRequest[] = [];
  const sessions = new Set<string>();
  let lastHeaders: IncomingHttpHeaders | null = null;
  const stateful = opts.stateful ?? false;

  const srv = http.createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const bodyText = await readRequestBody(req);
    const captured: CapturedRequest = {
      method: req.method || 'POST',
      url: req.url || '/mcp',
      headers: { ...req.headers },
      bodyText,
    };
    requests.push(captured);
    lastHeaders = captured.headers;

    if (req.method !== 'POST') {
      res.statusCode = 405;
      res.end('Method Not Allowed');
      return;
    }

    let payload: {
      jsonrpc?: string;
      id?: string | number | null;
      method?: string;
      params?: Record<string, unknown>;
    };
    try {
      payload = JSON.parse(bodyText || '{}') as typeof payload;
    } catch {
      res.statusCode = 400;
      res.setHeader('Content-Type', 'application/json');
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' },
        }),
      );
      return;
    }

    const method = payload.method || '';
    const id = payload.id ?? null;

    if (method === 'initialize') {
      if (stateful) {
        const sid = `mcp-sess-${crypto.randomUUID()}`;
        sessions.add(sid);
        res.setHeader('Mcp-Session-Id', sid);
      }
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json');
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: '2025-03-26',
            capabilities: { tools: {}, resources: {}, prompts: {} },
            serverInfo: { name: opts.serverName || 'mock-mcp', version: '1.0.0' },
          },
        }),
      );
      return;
    }

    if (stateful) {
      const sidHeader = req.headers['mcp-session-id'];
      const sid = typeof sidHeader === 'string' ? sidHeader : '';
      if (!sid || !sessions.has(sid)) {
        res.statusCode = 400;
        res.setHeader('Content-Type', 'application/json');
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            id,
            error: { code: -32000, message: 'Missing or invalid Mcp-Session-Id' },
          }),
        );
        return;
      }
    }

    if (method === 'notifications/initialized') {
      res.statusCode = 202;
      res.end();
      return;
    }

    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/json');

    if (method === 'tools/list') {
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result: { tools: opts.tools } }));
      return;
    }

    if (method === 'resources/list') {
      res.end(
        JSON.stringify({ jsonrpc: '2.0', id, result: { resources: opts.resources ?? [] } }),
      );
      return;
    }

    if (method === 'prompts/list') {
      res.end(JSON.stringify({ jsonrpc: '2.0', id, result: { prompts: opts.prompts ?? [] } }));
      return;
    }

    if (method === 'tools/call') {
      const params = payload.params ?? {};
      const toolName = typeof params.name === 'string' ? params.name : '';
      const toolArgs =
        params.arguments && typeof params.arguments === 'object'
          ? (params.arguments as Record<string, unknown>)
          : {};
      const resultPayload = opts.onToolCall
        ? opts.onToolCall(toolName, toolArgs, captured.headers)
        : { tool: toolName, arguments: toolArgs, ok: true };

      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(resultPayload) }],
          },
        }),
      );
      return;
    }

    res.end(
      JSON.stringify({
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      }),
    );
  });

  const { port, url } = await listenEphemeral(srv);
  return {
    url: `${url}/mcp`,
    port,
    requests,
    sessions,
    get lastHeaders() {
      return lastHeaders;
    },
    reset() {
      requests.length = 0;
      sessions.clear();
      lastHeaders = null;
    },
    close() {
      return new Promise<void>((resolve) => srv.close(() => resolve()));
    },
  };
}

// =============================================================================
// Playwright Console, Network, Viewport & Theme Assertions
// =============================================================================

const DEFAULT_IGNORED_URL_SUBSTRINGS = ['fonts.googleapis.com', 'fonts.gstatic.com'];

export interface ConsoleAssertionController {
  allowHttpErrors<T>(statuses: number[], fn: () => Promise<T>): Promise<T>;
  assertClean(): void;
  detach(): void;
}

export function attachConsoleAssertions(
  page: Page,
  options?: { ignoreUrlSubstrings?: string[] },
): ConsoleAssertionController {
  const ignoredUrls = [
    ...DEFAULT_IGNORED_URL_SUBSTRINGS,
    ...(options?.ignoreUrlSubstrings || []),
  ];
  const pageErrors: string[] = [];
  const consoleErrors: string[] = [];
  const badResponses: string[] = [];
  const allowedStatusStack: Set<number>[] = [];

  const isStatusAllowed = (status: number): boolean =>
    status < 500 && allowedStatusStack.some((set) => set.has(status));

  const onPageError = (err: Error) => {
    pageErrors.push(`pageerror: ${err.stack || err.message}`);
  };

  const onConsole = (msg: ConsoleMessage) => {
    if (msg.type() !== 'error') return;
    const text = msg.text();
    const locUrl = msg.location().url || '';
    if (ignoredUrls.some((sub) => text.includes(sub) || locUrl.includes(sub))) {
      return;
    }
    const statusMatch = /Failed to load resource: the server responded with a status of (\d{3})/.exec(
      text,
    );
    if (statusMatch && isStatusAllowed(Number(statusMatch[1]))) {
      return;
    }
    consoleErrors.push(`console.error: ${text}`);
  };

  const onResponse = (resp: PwResponse) => {
    const status = resp.status();
    if (status < 400) return;
    const url = resp.url();
    if (ignoredUrls.some((sub) => url.includes(sub))) return;
    if (status < 500 && isStatusAllowed(status)) return;
    badResponses.push(`HTTP ${status} ${resp.request().method()} ${url}`);
  };

  page.on('pageerror', onPageError);
  page.on('console', onConsole);
  page.on('response', onResponse);

  return {
    async allowHttpErrors<T>(statuses: number[], fn: () => Promise<T>): Promise<T> {
      const set = new Set<number>(statuses);
      allowedStatusStack.push(set);
      try {
        return await fn();
      } finally {
        const idx = allowedStatusStack.lastIndexOf(set);
        if (idx >= 0) {
          allowedStatusStack.splice(idx, 1);
        }
      }
    },
    assertClean(): void {
      const problems = [...pageErrors, ...consoleErrors, ...badResponses];
      if (problems.length > 0) {
        throw new Error(`Console/network assertions failed:\n  - ${problems.join('\n  - ')}`);
      }
    },
    detach(): void {
      page.off('pageerror', onPageError);
      page.off('console', onConsole);
      page.off('response', onResponse);
    },
  };
}

export async function assertNoHorizontalOverflow(page: Page, contextLabel = ''): Promise<void> {
  const { scrollWidth, innerWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    innerWidth: window.innerWidth,
  }));
  expect(
    scrollWidth,
    `Horizontal overflow detected${contextLabel ? ` (${contextLabel})` : ''}: scrollWidth=${scrollWidth} > innerWidth=${innerWidth}`,
  ).toBeLessThanOrEqual(innerWidth);
}

export async function assertResponsiveViewports(
  page: Page,
  extraCheck?: (viewport: 'desktop' | 'mobile') => Promise<void>,
): Promise<void> {
  await page.setViewportSize({ width: 1440, height: 900 });
  await expect(page.locator('aside').first()).toBeVisible();
  await assertNoHorizontalOverflow(page, 'desktop 1440x900');
  if (extraCheck) {
    await extraCheck('desktop');
  }

  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.locator('aside.hidden')).toBeHidden();
  await assertNoHorizontalOverflow(page, 'mobile 390x844');
  if (extraCheck) {
    await extraCheck('mobile');
  }

  await page.setViewportSize({ width: 1440, height: 900 });
}

function parseRgb(colorStr: string): [number, number, number] | null {
  const match = /rgba?\((\d+),\s*(\d+),\s*(\d+)/.exec(colorStr);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function relativeLuminance(rgb: [number, number, number]): number {
  const [r, g, b] = rgb.map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(fg: [number, number, number], bg: [number, number, number]): number {
  const l1 = relativeLuminance(fg);
  const l2 = relativeLuminance(bg);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

export async function assertLightAndDarkThemes(page: Page): Promise<void> {
  const readThemeStyles = () =>
    page.evaluate(() => {
      const html = document.documentElement;
      const bodyCs = getComputedStyle(document.body);
      const sheet = document.querySelector('.app-sheet');
      const sheetCs = sheet ? getComputedStyle(sheet) : null;
      return {
        theme: html.getAttribute('data-theme'),
        shellBg: bodyCs.backgroundColor,
        bodyColor: bodyCs.color,
        sheetBg: sheetCs?.backgroundColor ?? null,
        varShell: bodyCs.getPropertyValue('--shell').trim(),
        varSheet: bodyCs.getPropertyValue('--sheet').trim(),
        varInk: bodyCs.getPropertyValue('--ink').trim(),
      };
    });

  const themeBtn = page.locator('button[title^="Theme:"]').first();

  for (let i = 0; i < 3; i += 1) {
    const cur = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    if (cur === 'light') break;
    await themeBtn.click();
  }

  const light = await readThemeStyles();
  expect(light.theme).toBe('light');
  expect(light.shellBg).toBe('rgb(245, 245, 246)');
  expect(light.varShell).toBe('#f5f5f6');
  expect(['#ffffff', '#fff']).toContain(light.varSheet);
  expect(light.varInk).toBe('#111113');
  if (light.sheetBg) {
    expect(light.sheetBg).toBe('rgb(255, 255, 255)');
  }
  const lightFg = parseRgb(light.bodyColor);
  const lightBg = parseRgb(light.sheetBg ?? light.shellBg);
  expect(lightFg).not.toBeNull();
  expect(lightBg).not.toBeNull();
  if (lightFg && lightBg) {
    expect(contrastRatio(lightFg, lightBg)).toBeGreaterThanOrEqual(7);
  }
  await assertNoHorizontalOverflow(page, 'light theme');

  for (let i = 0; i < 3; i += 1) {
    const cur = await page.evaluate(() => document.documentElement.getAttribute('data-theme'));
    if (cur === 'dark') break;
    await themeBtn.click();
  }

  const dark = await readThemeStyles();
  expect(dark.theme).toBe('dark');
  expect(dark.shellBg).toBe('rgb(11, 11, 13)');
  expect(dark.varShell).toBe('#0b0b0d');
  expect(dark.varSheet).toBe('#131316');
  expect(dark.varInk).toBe('#f5f5f7');
  if (dark.sheetBg) {
    expect(dark.sheetBg).toBe('rgb(19, 19, 22)');
  }
  const darkFg = parseRgb(dark.bodyColor);
  const darkBg = parseRgb(dark.sheetBg ?? dark.shellBg);
  expect(darkFg).not.toBeNull();
  expect(darkBg).not.toBeNull();
  if (darkFg && darkBg) {
    expect(contrastRatio(darkFg, darkBg)).toBeGreaterThanOrEqual(7);
  }
  await assertNoHorizontalOverflow(page, 'dark theme');
}

export async function loginInBrowser(
  page: Page,
  baseUrl: string,
  email: string,
  password: string,
  guards?: ConsoleAssertionController,
): Promise<void> {
  const loadApp = async () => {
    await page.goto(baseUrl);
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  };
  if (guards) {
    // App.tsx probes GET /api/v1/auth/me on cold load before Sign in, which legitimately returns 401.
    await guards.allowHttpErrors([401], loadApp);
  } else {
    await loadApp();
  }
  await page.getByPlaceholder('admin@company.com').fill(email);
  await page.getByPlaceholder('••••••••').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
}

export async function logoutInBrowser(page: Page): Promise<void> {
  await page.locator('button[title="Sign out"]').click();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
}

export type ConsoleNavSectionLabel =
  | 'Overview'
  | 'AI Gateway'
  | 'MCP Gateway'
  | 'HTTP Routes'
  | 'Fleet'
  | 'Releases'
  | 'Security'
  | 'Traces';

export async function navigateSection(page: Page, label: ConsoleNavSectionLabel): Promise<void> {
  const navBtn = page.locator('nav').getByRole('button', { name: label, exact: true }).first();
  if (await navBtn.isVisible()) {
    await navBtn.click();
    return;
  }

  // Mobile (<1024px) fallback: open hamburger drawer first
  const mobileBar = page.locator('div.flex.lg\\:hidden').first();
  await mobileBar.locator('button').first().click();
  const mobileDrawer = page.locator('div.fixed.inset-0.z-50.lg\\:hidden aside');
  await expect(mobileDrawer).toBeVisible();
  await mobileDrawer.getByRole('button', { name: label, exact: true }).click();
  await expect(mobileDrawer).toBeHidden();
}
