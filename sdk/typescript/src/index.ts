// TypeScript client for the GuardChange HTTP API (docs/api.md). No dependencies: uses the platform `fetch`.
// Runs as-is on Node >= 22.18 (type stripping), Deno and Bun. For a private CA on Node, set NODE_EXTRA_CA_CERTS.

/** A failed call. `status` is undefined when the server was not reached or the client is misconfigured. */
export class GuardChangeError extends Error {
  readonly status: number | undefined;
  /** Stable code: the server's (`approval_required`, `adoption_incomplete`, ...) or `unreachable` / `invalid_config`. */
  readonly code: string;
  constructor(status: number | undefined, code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = "GuardChangeError";
    this.status = status;
    this.code = code;
  }
}

export interface SecretValue {
  path: string;
  version: number;
  /** JavaScript strings cannot be wiped from memory: keep the reference short-lived and never log it. */
  value: string;
}

export interface ClientOptions {
  server: string;
  token?: string;
}

export function isLoopbackUrl(url: string): boolean {
  try {
    const host = new URL(url).hostname;
    return host === "localhost" || host === "[::1]" || /^127(\.\d{1,3}){3}$/.test(host);
  } catch {
    return false;
  }
}

/** Secret paths are `[a-z0-9_.-]` segments separated by `/`; anything else is encoded and rejected by the server. */
const encodePath = (path: string) => path.split("/").map(encodeURIComponent).join("/");

export class GuardChangeClient {
  readonly server: string;
  readonly #token: string | undefined;

  constructor({ server, token }: ClientOptions) {
    // Parsed the way fetch parses it: `http:10.0.0.1`, a leading space or a tab inside the scheme are plain HTTP too.
    let protocol: string | undefined;
    try {
      protocol = new URL(server).protocol;
    } catch {
      protocol = undefined;
    }
    if (token && protocol !== "https:" && !(protocol === "http:" && isLoopbackUrl(server))) {
      throw new GuardChangeError(
        undefined,
        "invalid_config",
        "refusing to send a token over plain HTTP to a non-loopback server; use https://",
      );
    }
    // A loop, not /\/+$/: that regex is quadratic on a long run of slashes that are not at the end (CodeQL #5).
    let end = server.length;
    while (end > 0 && server[end - 1] === "/") end--;
    this.server = server.slice(0, end);
    this.#token = token;
  }

  /** The current version of a secret, or a given one. */
  async value(path: string, version?: number): Promise<SecretValue> {
    const query = version === undefined ? "" : `?version=${version}`;
    const v = (await this.get(`/v1/secrets/${encodePath(path)}:value${query}`)) as { version: number; value: string };
    return { path, version: v.version, value: v.value };
  }

  /** Reports that this identity has loaded `version`: the strongest adoption evidence for rotation. */
  acknowledge(path: string, version: number): Promise<unknown> {
    return this.post(`/v1/secrets/${encodePath(path)}:ack`, { version });
  }

  /** Metadata, versions, consumers and the open rotation. Never contains values. */
  describe(path: string): Promise<unknown> {
    return this.get(`/v1/secrets/${encodePath(path)}`);
  }

  get(apiPath: string): Promise<unknown> {
    return this.#call("GET", apiPath);
  }

  post(apiPath: string, body: unknown): Promise<unknown> {
    return this.#call("POST", apiPath, body);
  }

  async #call(method: string, apiPath: string, body?: unknown): Promise<unknown> {
    const headers: Record<string, string> = {};
    if (this.#token) headers.authorization = `Bearer ${this.#token}`;
    if (body !== undefined) headers["content-type"] = "application/json";
    let res: Response;
    try {
      res = await fetch(this.server + apiPath, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(30_000),
      });
    } catch (e) {
      throw new GuardChangeError(undefined, "unreachable", `cannot reach the server: ${(e as Error).message}`);
    }
    const data: any = await res.json().catch(() => null);
    if (res.ok) return data;
    throw new GuardChangeError(
      res.status,
      data?.error?.code ?? "http_error",
      data?.error?.message ?? "unexpected response",
    );
  }
}
