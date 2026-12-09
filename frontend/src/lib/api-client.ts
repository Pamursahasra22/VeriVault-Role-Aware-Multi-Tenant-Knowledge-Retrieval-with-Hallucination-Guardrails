/** Typed API client with in-memory access token storage, silent refresh rotation, and structured error parsing. */

import type { TokenPairResponse } from "@/types/api";

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || "/api/v1";
const REFRESH_STORAGE_KEY = "sentinelrag_refresh_token";

export class ApiClientError extends Error {
  status: number;
  code: string;
  requestId?: string;

  constructor(status: number, code: string, message: string, requestId?: string) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

let memoryAccessToken: string | null = null;
let inflightRefresh: Promise<string | null> | null = null;

export function setSessionTokens(accessToken: string | null, refreshToken?: string | null): void {
  memoryAccessToken = accessToken;
  if (typeof window === "undefined") return;
  if (refreshToken === undefined) return;
  if (refreshToken) {
    window.sessionStorage.setItem(REFRESH_STORAGE_KEY, refreshToken);
  } else {
    window.sessionStorage.removeItem(REFRESH_STORAGE_KEY);
  }
}

export function getStoredRefreshToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.sessionStorage.getItem(REFRESH_STORAGE_KEY);
}

export function getAccessToken(): string | null {
  return memoryAccessToken;
}

export function clearSessionTokens(): void {
  memoryAccessToken = null;
  if (typeof window !== "undefined") {
    window.sessionStorage.removeItem(REFRESH_STORAGE_KEY);
  }
}

export async function refreshAccessToken(): Promise<string | null> {
  if (inflightRefresh) return inflightRefresh;

  inflightRefresh = (async () => {
    const refreshToken = getStoredRefreshToken();
    if (!refreshToken) return null;

    try {
      const response = await fetch(`${API_BASE}/auth/refresh`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: refreshToken }),
      });

      if (!response.ok) {
        clearSessionTokens();
        return null;
      }

      const bundle = (await response.json()) as TokenPairResponse;
      setSessionTokens(bundle.access_token, bundle.refresh_token);
      return bundle.access_token;
    } catch {
      return null;
    } finally {
      inflightRefresh = null;
    }
  })();

  return inflightRefresh;
}

async function parseError(response: Response): Promise<ApiClientError> {
  try {
    const body = await response.json();
    const err = body?.error;
    if (err && typeof err.message === "string") {
      return new ApiClientError(
        response.status,
        String(err.code || "request_failed"),
        err.message,
        err.request_id,
      );
    }
    if (typeof body?.detail === "string") {
      return new ApiClientError(response.status, "request_failed", body.detail);
    }
    if (Array.isArray(body?.detail) && body.detail.length > 0) {
      const first = body.detail[0];
      const field = Array.isArray(first?.loc) ? first.loc.slice(1).join(".") : "";
      const msg = typeof first?.msg === "string" ? first.msg : "Validation failed.";
      return new ApiClientError(
        response.status,
        "validation_error",
        field ? `${field}: ${msg}` : msg,
      );
    }
  } catch {
    // Non-JSON error body
  }
  return new ApiClientError(
    response.status,
    "request_failed",
    `Request failed with status ${response.status}.`,
  );
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit & { skipAuth?: boolean } = {},
): Promise<T> {
  const { skipAuth = false, headers: customHeaders, ...rest } = options;

  const buildHeaders = (token: string | null): Headers => {
    const headers = new Headers(customHeaders);
    if (!skipAuth && token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
    if (!(rest.body instanceof FormData) && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    return headers;
  };

  let token = skipAuth ? null : memoryAccessToken;
  if (!skipAuth && !token && getStoredRefreshToken()) {
    token = await refreshAccessToken();
  }

  let response = await fetch(`${API_BASE}${path}`, {
    ...rest,
    headers: buildHeaders(token),
  });

  if (response.status === 401 && !skipAuth && getStoredRefreshToken()) {
    const renewed = await refreshAccessToken();
    if (renewed) {
      response = await fetch(`${API_BASE}${path}`, {
        ...rest,
        headers: buildHeaders(renewed),
      });
    }
  }

  if (!response.ok) {
    throw await parseError(response);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

export async function apiFetchBlob(path: string): Promise<Blob> {
  let token = memoryAccessToken;
  if (!token && getStoredRefreshToken()) {
    token = await refreshAccessToken();
  }

  const makeReq = (bearer: string | null) =>
    fetch(`${API_BASE}${path}`, {
      headers: bearer ? { Authorization: `Bearer ${bearer}` } : undefined,
    });

  let response = await makeReq(token);
  if (response.status === 401 && getStoredRefreshToken()) {
    const renewed = await refreshAccessToken();
    if (renewed) {
      response = await makeReq(renewed);
    }
  }

  if (!response.ok) {
    throw await parseError(response);
  }

  return response.blob();
}
