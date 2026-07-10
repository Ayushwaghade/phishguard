import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import { ShieldCheck, Lock, AlertCircle, Loader } from 'lucide-react';

const Login = () => {
  const navigate = useNavigate();
  const [apiKey, setApiKey] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleLogin = async (e) => {
    e.preventDefault();
    setError('');
    
    if (!apiKey.trim()) {
      setError('API Key cannot be empty');
      return;
    }

    setLoading(true);
    const apiURL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

    try {
      // Call GET /health with entered key as x-api-key header
      const response = await axios.get(`${apiURL}/health`, {
        headers: { 'x-api-key': apiKey },
      });

      if (response.status === 200) {
        localStorage.setItem('phishguard_admin_key', apiKey);
        navigate('/');
      }
    } catch (err) {
      if (err.response && err.response.status === 403) {
        setError('Invalid API key');
      } else if (!err.response) {
        setError('Backend unreachable');
      } else {
        setError('An unexpected error occurred. Please try again.');
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-bg flex items-center justify-center p-4 transition-colors duration-300">
      <div className="w-full max-w-md bg-surface border border-border rounded-2xl shadow-xl p-8 relative overflow-hidden transition-colors duration-300">
        
        {/* Decorative Top Bar */}
        <div className="absolute top-0 left-0 right-0 h-1.5 bg-primary"></div>

        {/* Logo / Header */}
        <div className="flex flex-col items-center mb-8">
          <div className="w-16 h-16 rounded-2xl bg-primary/10 flex items-center justify-center text-primary mb-4">
            <ShieldCheck className="w-10 h-10" />
          </div>
          <h2 className="text-2xl font-bold text-text">PhishGuard AI</h2>
          <p className="text-subtext text-sm">Administrative Dashboard Login</p>
        </div>

        {/* Error Alert */}
        {error && (
          <div className="mb-6 p-4 bg-red-500/10 border border-red-500/20 text-red-500 text-sm rounded-xl flex items-center gap-3">
            <AlertCircle className="w-5 h-5 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {/* Input Form */}
        <form onSubmit={handleLogin} className="space-y-6">
          <div>
            <label className="block text-xs font-bold uppercase tracking-wider text-subtext mb-2" htmlFor="api-key">
              Admin API Key
            </label>
            <div className="relative">
              <span className="absolute inset-y-0 left-0 pl-3.5 flex items-center text-subtext">
                <Lock className="w-5 h-5" />
              </span>
              <input
                id="api-key"
                type="password"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="Enter admin credential"
                className="w-full bg-bg border border-border text-text rounded-xl py-3 pl-11 pr-4 text-sm focus:outline-none focus:border-primary transition-all font-mono"
                disabled={loading}
              />
            </div>
          </div>

          <button
            type="submit"
            className="w-full bg-primary hover:bg-primary/95 text-white font-bold py-3 px-4 rounded-xl transition-all flex items-center justify-center gap-2 disabled:opacity-50 select-none shadow-md shadow-primary/20"
            disabled={loading}
          >
            {loading ? (
              <>
                <Loader className="w-5 h-5 animate-spin" />
                <span>Validating Key...</span>
              </>
            ) : (
              <span>Access Admin Panel</span>
            )}
          </button>
        </form>
      </div>
    </div>
  );
};

export default Login;
