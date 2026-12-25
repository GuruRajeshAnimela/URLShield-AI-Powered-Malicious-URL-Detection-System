const STORAGE_KEY = 'urlshield_api_base_url';
const DEFAULT_API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000';

export function getApiBaseUrl() {
  const saved = window.localStorage.getItem(STORAGE_KEY);
  return (saved || DEFAULT_API_BASE_URL).replace(/\/+$/, '');
}

export function setApiBaseUrl(url) {
  const cleaned = (url || '').trim().replace(/\/+$/, '');
  if (!cleaned) {
    window.localStorage.removeItem(STORAGE_KEY);
    return DEFAULT_API_BASE_URL;
  }
  window.localStorage.setItem(STORAGE_KEY, cleaned);
  return cleaned;
}

export function resetApiBaseUrl() {
  window.localStorage.removeItem(STORAGE_KEY);
  return DEFAULT_API_BASE_URL;
}

async function requestJson(path, options = {}) {
  const baseUrl = getApiBaseUrl();
  const response = await fetch(`${baseUrl}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
    ...options,
  });

  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  if (!response.ok) {
    const message =
      (data && (data.error || data.message)) ||
      `Request failed with status ${response.status}`;
    const err = new Error(message);
    err.status = response.status;
    err.data = data;
    throw err;
  }

  return data;
}

export function checkHealth() {
  return requestJson('/');
}

export function fetchModelInfo() {
  return requestJson('/api/model-info');
}

export function predictUrl(url) {
  return requestJson('/api/predict', {
    method: 'POST',
    body: JSON.stringify({ url }),
  });
}

export function fetchScanHistory(limit = 100) {
  return requestJson(`/api/history?limit=${encodeURIComponent(limit)}`);
}

export function clearScanHistory() {
  return requestJson('/api/history', {
    method: 'DELETE',
  });
}
