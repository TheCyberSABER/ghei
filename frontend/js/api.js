/**
 * Authenticated API client using HttpOnly session cookies + CSRF header protection.
 */

class ApiClient {
  constructor() {
    this.csrfToken = null;
  }

  setCsrfToken(token) {
    this.csrfToken = token || null;
  }

  async request(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (options.body !== undefined && !(options.body instanceof FormData)) {
      headers.set("Content-Type", "application/json");
    }
    if (!["GET", "HEAD", "OPTIONS"].includes(method) && this.csrfToken) {
      headers.set("X-CSRF-Token", this.csrfToken);
    }

    const response = await fetch(path, {
      ...options,
      method,
      headers,
      credentials: "same-origin",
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
    const response = await fetch(path, {
      method: "GET",
      credentials: "same-origin",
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
