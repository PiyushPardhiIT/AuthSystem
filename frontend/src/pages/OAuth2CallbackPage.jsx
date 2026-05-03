/**
 * This page handles the redirect FROM our backend AFTER OAuth2 login.
 * The backend sends: /oauth2/callback?token=<accessToken>
 * We extract the token, store it, fetch user info, redirect to dashboard.
 */
import React, { useEffect } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { setAccessToken } from '../services/api';
import { authService } from '../services/authService';
import { useAuth } from '../context/AuthContext';
import toast from 'react-hot-toast';

export default function OAuth2CallbackPage() {
  const [params]    = useSearchParams();
  const navigate    = useNavigate();
  const { initAuth } = useAuth();

  useEffect(() => {
    const token = params.get('token');
    const error = params.get('error');

    if (error) {
      toast.error(decodeURIComponent(error));
      navigate('/login');
      return;
    }

    if (token) {
      setAccessToken(token);
      // Re-init auth context with new token
      authService.getCurrentUser()
        .then(() => { toast.success('Logged in successfully!'); navigate('/dashboard'); })
        .catch(() => { toast.error('Authentication failed'); navigate('/login'); });
    } else {
      navigate('/login');
    }
  }, []);

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-900">
      <div className="text-center text-white">
        <div className="w-10 h-10 border-4 border-indigo-500 border-t-transparent rounded-full animate-spin mx-auto mb-4"/>
        <p className="text-slate-400">Completing sign in...</p>
      </div>
    </div>
  );
}