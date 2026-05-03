/**
 * ARCHITECTURE DECISION: Access token in memory (not localStorage).
 *
 * localStorage → readable by any JS → XSS can steal it.
 * In-memory variable → cleared on page refresh → XSS can't read it across sessions.
 *
 * Tradeoff: User gets logged out on page refresh.
 * Solution: The refresh token (httpOnly cookie) silently issues a new access token on load.
 *
 * FAILED QUEUE PATTERN:
 * If 5 requests fire simultaneously and all get 401, we don't want 5 refresh calls.
 * We queue requests 2-5 while request 1 triggers the refresh, then replay all 5.
 */
import axios from 'axios';

const BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8080';

let accessToken = null;
export const setAccessToken = (t) => { accessToken = t; };
export const getAccessToken  = () => accessToken;
export const clearAccessToken = () => { accessToken = null; };

const api = axios.create({
  baseURL: BASE_URL,
  timeout: 10000,
  headers: { 'Content-Type': 'application/json' },
  withCredentials: true, // sends httpOnly cookies automatically
});

// Attach access token to every request
api.interceptors.request.use((config) => {
  if (accessToken) config.headers.Authorization = `Bearer ${accessToken}`;
  return config;
});

// Auto-refresh on 401
let isRefreshing = false;
let queue = [];

const processQueue = (error, token = null) => {
  queue.forEach(({ resolve, reject }) => error ? reject(error) : resolve(token));
  queue = [];
};

api.interceptors.response.use(
  (res) => res,
  async (error) => {
    const original = error.config;

    if (error.response?.status === 401
        && !original._retry
        && !original.url?.includes('/auth/refresh')
        && !original.url?.includes('/auth/login')) {

      if (isRefreshing) {
        return new Promise((resolve, reject) => queue.push({ resolve, reject }))
          .then((token) => { original.headers.Authorization = `Bearer ${token}`; return api(original); });
      }

      original._retry = true;
      isRefreshing = true;

      try {
        const res = await api.post('/api/auth/refresh');
        const newToken = res.data.data.accessToken;
        setAccessToken(newToken);
        processQueue(null, newToken);
        original.headers.Authorization = `Bearer ${newToken}`;
        return api(original);
      } catch (err) {
        processQueue(err, null);
        clearAccessToken();
        window.dispatchEvent(new CustomEvent('auth:logout'));
        return Promise.reject(err);
      } finally {
        isRefreshing = false;
      }
    }

    return Promise.reject(error);
  }
);

export default api;