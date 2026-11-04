const BASE = "/api/v1";
const CLIENT_HEADER = { "X-SentinelCore-Client": "web" };

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

type Params = Record<string, string | number | boolean | string[] | null | undefined>;

export function buildQuery(params?: Params): string {
  if (!params) return "";
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) value.forEach((item) => query.append(key, item));
    else query.set(key, String(value));
  }
  const text = query.toString();
  return text ? `?${text}` : "";
}

async function readError(response: Response): Promise<string> {
  try {
    const body = await response.json();
    if (typeof body?.detail === "string") return body.detail;
  } catch {
    /* non-JSON error body */
  }
  if (response.status === 429) return "Too many requests. Please wait and try again.";
  return response.status >= 500 ? "The server could not complete this request." : `Request failed (${response.status}).`;
}

export async function api<T = unknown>(path: string, options: { method?: string; body?: unknown; params?: Params; signal?: AbortSignal } = {}): Promise<T> {
  const { method = "GET", body, params, signal } = options;
  let response: Response;
  try {
    response = await fetch(BASE + path + buildQuery(params), {
      method, signal, credentials: "same-origin",
      headers: { ...CLIENT_HEADER, ...(body !== undefined ? { "Content-Type": "application/json" } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (error) {
    if ((error as Error).name === "AbortError") throw error;
    throw new ApiError(0, "Could not reach the SentinelCore server. Check that it is running.");
  }
  if (!response.ok) {
    if (response.status === 401 && !path.startsWith("/auth/")) window.dispatchEvent(new Event("sc:session-lost"));
    throw new ApiError(response.status, await readError(response));
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

/** XMLHttpRequest rather than fetch, because fetch has no upload progress events. */
export function uploadFile<T>(path: string, file: File, onProgress: (percent: number) => void): Promise<T> {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open("POST", BASE + path);
    request.setRequestHeader("X-SentinelCore-Client", "web");
    request.upload.onprogress = (event) => { if (event.lengthComputable) onProgress(Math.round((event.loaded / event.total) * 100)); };
    request.onload = () => {
      let body: { detail?: string } | null = null;
      try { body = JSON.parse(request.responseText); } catch { /* handled below */ }
      if (request.status >= 200 && request.status < 300) resolve(body as T);
      else reject(new ApiError(request.status, body?.detail ?? `Upload failed (${request.status}).`));
    };
    request.onerror = () => reject(new ApiError(0, "The upload was interrupted. Check your connection and try again."));
    const form = new FormData();
    form.append("file", file);
    request.send(form);
  });
}

export const downloadUrl = (path: string, params?: Params) => BASE + path + buildQuery(params);
export const errorMessage = (error: unknown) => (error instanceof Error ? error.message : "Something went wrong.");
