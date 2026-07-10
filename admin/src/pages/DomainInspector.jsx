import React, { useState } from 'react';
import client from '../api/client';
import RiskBadge from '../components/RiskBadge';
import { 
  Search, 
  Loader, 
  AlertTriangle, 
  ShieldCheck, 
  ChevronDown, 
  ChevronUp, 
  Check, 
  ShieldAlert, 
  AlertCircle 
} from 'lucide-react';

const DomainInspector = () => {
  const [domainInput, setDomainInput] = useState('');
  const [status, setStatus] = useState('idle'); // 'idle' | 'loading' | 'result' | 'flagged' | 'safe'
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [featuresExpanded, setFeaturesExpanded] = useState(false);

  const handleInspect = async (e) => {
    e.preventDefault();
    if (!domainInput.trim()) {
      setError('Please enter a valid domain or URL to inspect.');
      return;
    }

    setStatus('loading');
    setError('');
    setResult(null);

    try {
      const response = await client.post('/admin/inspect', {
        domain: domainInput.trim()
      });
      setResult(response.data);
      setStatus('result');
    } catch (err) {
      console.error('Inspect domain failed:', err);
      setStatus('idle');
      if (err.response && err.response.data && err.response.data.detail) {
        setError(err.response.data.detail);
      } else {
        setError('Failed to analyze the domain. Please verify that the backend is running.');
      }
    }
  };

  const handleFlagAsThreat = async () => {
    if (!result) return;
    try {
      setError('');
      await client.post('/admin/flagged', {
        domain: result.domain,
        risk_score: result.risk_score
      });
      setStatus('flagged');
    } catch (err) {
      console.error('Flag domain failed:', err);
      setError('Failed to flag domain. Please try again.');
    }
  };

  const handleMarkAsSafe = async () => {
    if (!result) return;
    try {
      setError('');
      await client.post('/admin/trusted', {
        domain: result.domain
      });
      setStatus('safe');
    } catch (err) {
      console.error('Mark domain safe failed:', err);
      setError('Failed to mark domain as safe. Please try again.');
    }
  };

  const isSuspiciousFeature = (key, val) => {
    if (key === 'phish_hints' && val > 0) return true;
    if (key === 'prefix_suffix' && val === 1) return true;
    if (key === 'nb_subdomains' && val > 3) return true;
    if (key === 'https_token' && val === 1) return true;
    if (key === 'ip' && val === 1) return true;
    return false;
  };

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Title block */}
      <div>
        <h1 className="text-3xl font-extrabold text-text tracking-tight">Domain Inspector</h1>
        <p className="text-subtext text-sm mt-1">
          Perform inline feature extraction, check ML model classification and similarity matching on any domain.
        </p>
      </div>

      {/* Main Inspector Input Form */}
      <div className="bg-surface p-6 rounded-2xl border border-border shadow-sm">
        <form onSubmit={handleInspect} className="flex gap-4">
          <div className="relative flex-1">
            <span className="absolute inset-y-0 left-0 pl-3.5 flex items-center text-subtext">
              <Search className="w-5 h-5" />
            </span>
            <input
              type="text"
              placeholder="Enter domain to inspect (e.g. paypa1-login.com)..."
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              className="w-full bg-bg border border-border text-text rounded-xl py-3 pl-11 pr-4 text-sm focus:outline-none focus:border-primary transition-all font-mono"
              disabled={status === 'loading'}
            />
          </div>
          <button
            type="submit"
            disabled={status === 'loading'}
            className="bg-primary hover:bg-primary/95 text-white font-bold px-6 rounded-xl transition-all flex items-center gap-2 select-none shadow-md shadow-primary/10 disabled:opacity-50"
          >
            {status === 'loading' ? (
              <Loader className="w-5 h-5 animate-spin" />
            ) : (
              <span>Inspect</span>
            )}
          </button>
        </form>

        {error && (
          <div className="mt-4 p-4 bg-red-500/10 border border-red-500/20 text-red-500 text-sm rounded-xl flex items-center gap-3">
            <AlertCircle className="w-5 h-5 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Loading state indicator */}
      {status === 'loading' && (
        <div className="flex flex-col items-center justify-center p-12 bg-surface rounded-2xl border border-border min-h-[300px] gap-3">
          <Loader className="w-10 h-10 text-primary animate-spin" />
          <h3 className="font-bold text-text">Running Extraction & Classification</h3>
          <p className="text-xs text-subtext text-center max-w-sm">
            Extracting 55 structural URL features, checking brand similarities, and running ML model prediction...
          </p>
        </div>
      )}

      {/* Success Flagged State */}
      {status === 'flagged' && (
        <div className="p-8 bg-surface border border-border rounded-2xl shadow-sm text-center flex flex-col items-center justify-center min-h-[300px]">
          <div className="w-16 h-16 bg-red-500/10 text-red-500 rounded-full flex items-center justify-center mb-4">
            <ShieldAlert className="w-10 h-10" />
          </div>
          <h2 className="text-xl font-bold text-text mb-2">Domain Flagged ✅</h2>
          <p className="text-sm text-subtext max-w-md mb-6">
            The domain <strong className="font-mono text-text">{result?.domain}</strong> has been manually marked as dangerous and added to the community blacklist.
          </p>
          <button
            onClick={() => { setStatus('idle'); setDomainInput(''); }}
            className="bg-bg border border-border hover:bg-border text-text font-bold px-5 py-2 rounded-xl transition-colors text-sm"
          >
            Inspect Another Domain
          </button>
        </div>
      )}

      {/* Success Marked Safe State */}
      {status === 'safe' && (
        <div className="p-8 bg-surface border border-border rounded-2xl shadow-sm text-center flex flex-col items-center justify-center min-h-[300px]">
          <div className="w-16 h-16 bg-green-500/10 text-green-500 rounded-full flex items-center justify-center mb-4">
            <ShieldCheck className="w-10 h-10" />
          </div>
          <h2 className="text-xl font-bold text-text mb-2">Domain Marked Safe ✅</h2>
          <p className="text-sm text-subtext max-w-md mb-6">
            The domain <strong className="font-mono text-text">{result?.domain}</strong> has been added to the dynamic whitelist. It will bypass future ML scans and return safe.
          </p>
          <button
            onClick={() => { setStatus('idle'); setDomainInput(''); }}
            className="bg-bg border border-border hover:bg-border text-text font-bold px-5 py-2 rounded-xl transition-colors text-sm"
          >
            Inspect Another Domain
          </button>
        </div>
      )}

      {/* Display Result Details */}
      {status === 'result' && result && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          
          {/* Main summary view */}
          <div className="bg-surface p-6 rounded-2xl border border-border shadow-sm lg:col-span-2 space-y-6">
            <div className="flex justify-between items-start border-b border-border pb-4">
              <div>
                <span className="text-[10px] text-subtext uppercase tracking-widest font-bold">Domain Inspected</span>
                <h2 className="text-lg font-bold font-mono text-text mt-0.5 break-all">{result.domain}</h2>
              </div>
              <RiskBadge level={result.risk_level} />
            </div>

            {/* Quick Metrics */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
              <div className="bg-bg p-4 rounded-xl border border-border">
                <span className="text-xs text-subtext uppercase font-semibold">Prediction</span>
                <span className={`block font-extrabold uppercase mt-1 ${result.prediction === 'phishing' ? 'text-red-500' : 'text-green-500'}`}>
                  {result.prediction}
                </span>
              </div>
              <div className="bg-bg p-4 rounded-xl border border-border">
                <span className="text-xs text-subtext uppercase font-semibold">Confidence</span>
                <span className="block font-extrabold text-text mt-1">
                  {result.confidence.toFixed(1)}%
                </span>
              </div>
              <div className="bg-bg p-4 rounded-xl border border-border">
                <span className="text-xs text-subtext uppercase font-semibold">Risk Score</span>
                <span className={`block font-extrabold mt-1 ${result.risk_score >= 50 ? 'text-red-500' : 'text-green-500'}`}>
                  {result.risk_score}/100
                </span>
              </div>
            </div>

            {/* Brand Impersonation Warning */}
            {result.similarity?.is_similar && (
              <div className="p-4 bg-orange-500/10 border border-orange-500/20 text-orange-600 dark:text-orange-400 text-sm rounded-xl flex items-center gap-3">
                <AlertTriangle className="w-5 h-5 shrink-0" />
                <div>
                  <strong>Brand Impersonation Warning:</strong> Domain closely resembles{' '}
                  <strong className="underline">{result.similarity.impersonates}</strong> (Similarity:{' '}
                  {Math.round(result.similarity.similarity_score * 100)}%)
                </div>
              </div>
            )}

            {/* Matching reasons */}
            <div className="space-y-3">
              <h3 className="font-bold text-text text-sm">Threat Indicators Match:</h3>
              {result.reasons && result.reasons.length > 0 ? (
                <ul className="list-disc pl-5 space-y-1 text-sm text-subtext">
                  {result.reasons.map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-subtext italic">No suspicious indicators triggered during inspection.</p>
              )}
            </div>

            {/* Actions block */}
            <div className="border-t border-border pt-6 flex flex-wrap gap-4">
              <button
                onClick={handleFlagAsThreat}
                className="flex-1 min-w-[140px] bg-red-600 hover:bg-red-500 text-white font-bold py-3 px-4 rounded-xl transition-all flex items-center justify-center gap-2 select-none shadow-md shadow-red-500/10"
              >
                <ShieldAlert className="w-5 h-5" />
                Flag as Threat
              </button>
              <button
                onClick={handleMarkAsSafe}
                className="flex-1 min-w-[140px] bg-green-600 hover:bg-green-500 text-white font-bold py-3 px-4 rounded-xl transition-all flex items-center justify-center gap-2 select-none shadow-md shadow-green-500/10"
              >
                <Check className="w-5 h-5" />
                Mark as Safe
              </button>
            </div>
          </div>

          {/* Collapsible details pane for the 55 features */}
          <div className="bg-surface p-6 rounded-2xl border border-border shadow-sm flex flex-col">
            <button
              onClick={() => setFeaturesExpanded(!featuresExpanded)}
              className="flex justify-between items-center text-text font-bold text-base hover:text-primary transition-colors focus:outline-none"
            >
              <span>Extracted Features (55)</span>
              {featuresExpanded ? <ChevronUp className="w-5 h-5" /> : <ChevronDown className="w-5 h-5" />}
            </button>
            
            <p className="text-xs text-subtext mt-1.5 mb-4">
              Raw structural metadata parsed from URL hostname and path components.
            </p>

            <div 
              className={`space-y-1.5 transition-all duration-300 overflow-y-auto max-h-[360px] pr-1 ${
                featuresExpanded ? 'block opacity-100' : 'hidden md:block md:opacity-100'
              }`}
            >
              {result.features && Object.keys(result.features).length > 0 ? (
                Object.entries(result.features).map(([key, val]) => {
                  const suspicious = isSuspiciousFeature(key, val);
                  return (
                    <div 
                      key={key} 
                      className={`flex justify-between items-center py-1.5 px-2.5 rounded-lg text-xs font-mono border ${
                        suspicious 
                          ? 'bg-red-500/10 text-red-500 border-red-500/20' 
                          : 'bg-bg text-text border-border'
                      }`}
                    >
                      <span className="truncate mr-2 font-medium" title={key}>{key}</span>
                      <span className="font-extrabold">{typeof val === 'number' ? val.toLocaleString() : String(val)}</span>
                    </div>
                  );
                })
              ) : (
                <div className="text-center text-subtext text-xs py-6">
                  No features extracted.
                </div>
              )}
            </div>
          </div>

        </div>
      )}
    </div>
  );
};

export default DomainInspector;
