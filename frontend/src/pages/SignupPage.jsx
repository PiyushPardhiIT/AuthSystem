import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import toast from 'react-hot-toast';
import { useAuth } from '../context/AuthContext';
import { authService } from '../services/authService';

export default function SignupPage() {
  const [form, setForm]       = useState({ name: '', email: '', password: '' });
  const [loading, setLoading] = useState(false);
  const { signup }            = useAuth();
  const navigate              = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (form.password.length < 8) { toast.error('Password must be at least 8 characters'); return; }
    setLoading(true);
    try {
      await signup(form);
      toast.success('Account created! Check your email to verify.');
      navigate('/dashboard');
    } catch (err) {
      toast.error(err.response?.data?.message || 'Signup failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-indigo-950 to-slate-900 flex items-center justify-center p-4">
      <div className="w-full max-w-md">
        <div className="text-center mb-8">
          <h1 className="text-2xl font-bold text-white">Create your account</h1>
          <p className="text-slate-400 text-sm mt-1">Start your journey today</p>
        </div>

        <div className="bg-white/5 backdrop-blur border border-white/10 rounded-2xl p-8">
          {/* OAuth2 — same buttons as login page */}
          {['google', 'github', 'facebook'].map(p => (
            <button key={p} onClick={() => authService.initiateOAuth2Login(p)}
              className="w-full flex items-center justify-center gap-2 px-4 py-2.5 mb-3
                         bg-white/5 hover:bg-white/10 border border-white/10 rounded-lg
                         text-white text-sm font-medium transition-all capitalize">
              Continue with {p}
            </button>
          ))}

          <div className="flex items-center gap-3 my-6">
            <div className="flex-1 border-t border-white/10" />
            <span className="text-xs text-slate-500 uppercase tracking-widest">or</span>
            <div className="flex-1 border-t border-white/10" />
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {[
              { name: 'name',     type: 'text',     label: 'Full name',        placeholder: 'John Doe' },
              { name: 'email',    type: 'email',    label: 'Email address',    placeholder: 'you@example.com' },
              { name: 'password', type: 'password', label: 'Password',         placeholder: '8+ characters' },
            ].map(({ name, type, label, placeholder }) => (
              <div key={name}>
                <label className="block text-sm font-medium text-slate-300 mb-1.5">{label}</label>
                <input type={type} name={name} required placeholder={placeholder}
                  value={form[name]} onChange={e => setForm(p => ({...p, [name]: e.target.value}))}
                  className="w-full px-4 py-2.5 bg-white/5 border border-white/10 rounded-lg
                             text-white placeholder-slate-500 text-sm focus:outline-none
                             focus:ring-2 focus:ring-indigo-500 transition-all" />
              </div>
            ))}

            <button type="submit" disabled={loading}
              className="w-full py-2.5 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50
                         text-white font-medium rounded-lg text-sm transition-all">
              {loading ? 'Creating account...' : 'Create account'}
            </button>
          </form>

          <p className="mt-6 text-center text-sm text-slate-400">
            Already have an account?{' '}
            <Link to="/login" className="text-indigo-400 hover:text-indigo-300 font-medium">Sign in</Link>
          </p>
        </div>
      </div>
    </div>
  );
}