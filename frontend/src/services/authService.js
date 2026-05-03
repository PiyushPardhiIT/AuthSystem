import api, { setAccessToken, clearAccessToken } from './api';

export const authService = {
  signup: async (data) => {
    const res = await api.post('/api/auth/signup', data);
    setAccessToken(res.data.data.accessToken);
    return res.data.data;
  },

  login: async (data) => {
    const res = await api.post('/api/auth/login', data);
    setAccessToken(res.data.data.accessToken);
    return res.data.data;
  },

  // Redirects browser to Spring Security's OAuth2 authorization endpoint.
  // Spring handles: redirect → provider consent → callback → JWT issuance → redirect to frontend.
  initiateOAuth2Login: (provider) => {
    window.location.href = `${import.meta.env.VITE_API_URL || 'http://localhost:8080'}/oauth2/authorize/${provider}`;
  },

  logout: async () => {
    try { await api.post('/api/auth/logout'); }
    finally { clearAccessToken(); }
  },

  getCurrentUser: async () => {
    const res = await api.get('/api/auth/me');
    return res.data.data;
  },

  forgotPassword: async (email) => {
    const res = await api.post('/api/auth/forgot-password', { email });
    return res.data;
  },

  resetPassword: async (token, newPassword) => {
    const res = await api.post('/api/auth/reset-password', { token, newPassword });
    return res.data;
  },

  verifyEmail: async (token) => {
    const res = await api.post(`/api/auth/verify-email?token=${token}`);
    return res.data;
  },
};