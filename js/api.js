/**
 * Authenticated API client supporting both:
 * 1. Same-origin mode (local / self-hosted server): HttpOnly cookie + X-CSRF-Token header
 * 2. Cross-origin static mode (e.g., GitHub Pages): browser-configured backend URL + Bearer JWT
 */

const BEARER_STORAGE_KEY = "ghei_bearer_token";
const BACKEND_URL_STORAGE_KEY = "ghei_api_base_url";

class ApiClient {
  constructor() {
    const rawConfig = (window.GHEI_CONFIG && window.GHEI_CONFIG.apiBaseUrl) || "";
    this.staticConfiguredBase = String(rawConfig).replace(/\/+$/, "");
    const storedUrl = this.needsBackendConfig
      ? (localStorage.getItem(BACKEND_URL_STORAGE_KEY) || "")
      : "";
    this.baseUrl = this.staticConfiguredBase || storedUrl.replace(/\/+$/, "");
    this.csrfToken = null;
    this.bearerToken = this.isCrossOrigin
      ? sessionStorage.getItem(BEARER_STORAGE_KEY)
      : null;
  }

  get needsBackendConfig() {
    if (this.staticConfiguredBase) {
      return false;
    }
    const host = window.location.hostname || "";
    return host.endsWith(".github.io") || window.location.protocol === "file:";
  }

  get isCrossOrigin() {
    return Boolean(this.baseUrl);
  }

  hasBearerToken() {
    return Boolean(this.bearerToken);
  }

  setBackendUrl(url) {
    const cleaned = String(url || "").trim().replace(/\/+$/, "");
    if (!cleaned || (!cleaned.startsWith("https://") && !cleaned.startsWith("http://"))) {
      throw new Error("Backend Server URL must start with https:// or http://.");
    }
    this.baseUrl = cleaned;
    if (this.needsBackendConfig) {
      localStorage.setItem(BACKEND_URL_STORAGE_KEY, cleaned);
    }
  }

  setCsrfToken(token) {
    this.csrfToken = token || null;
  }

  setAuthSession(authPayload) {
    this.csrfToken = (authPayload && authPayload.csrf_token) || null;
    if (this.isCrossOrigin && authPayload && authPayload.access_token) {
      this.bearerToken = authPayload.access_token;
      sessionStorage.setItem(BEARER_STORAGE_KEY, authPayload.access_token);
    }
  }

  clearSession() {
    this.csrfToken = null;
    this.bearerToken = null;
    sessionStorage.removeItem(BEARER_STORAGE_KEY);
  }

  _buildUrl(path) {
    return `${this.baseUrl}${path}`;
  }

  async request(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (options.body !== undefined && !(options.body instanceof FormData)) {
      headers.set("Content-Type", "application/json");
    }
    if (this.isCrossOrigin && this.bearerToken) {
      headers.set("Authorization", `Bearer ${this.bearerToken}`);
    } else if (!["GET", "HEAD", "OPTIONS"].includes(method) && this.csrfToken) {
      headers.set("X-CSRF-Token", this.csrfToken);
    }

    const response = await fetch(this._buildUrl(path), {
      ...options,
      method,
      headers,
      credentials: this.isCrossOrigin ? "omit" : "same-origin",
      body: options.body !== undefined && typeof options.body !== "string"
        ? JSON.stringify(options.body)
        : options.body,
    });

    if (response.status === 204) {
      return null;
    }

    const contentType = response.headers.get("content-type") || "";
    const payload = contentType.includes("application/json")
      ? await response.json()
      : await response.text();

    if (!response.ok) {
      if (response.status === 401) {
        this.clearSession();
      }
      const detail = typeof payload === "object" && payload && payload.detail
        ? (typeof payload.detail === "string" ? payload.detail : JSON.stringify(payload.detail))
        : `HTTP ${response.status}`;
      const err = new Error(detail);
      err.status = response.status;
      throw err;
    }

    return payload;
  }

  async download(path, filename) {
    const headers = new Headers();
    if (this.isCrossOrigin && this.bearerToken) {
      headers.set("Authorization", `Bearer ${this.bearerToken}`);
    }
    const response = await fetch(this._buildUrl(path), {
      method: "GET",
      headers,
      credentials: this.isCrossOrigin ? "omit" : "same-origin",
    });
    if (!response.ok) {
      throw new Error(`Export failed with HTTP ${response.status}`);
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }
}

export const api = new ApiClient();
