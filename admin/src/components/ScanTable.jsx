import React from 'react';
import RiskBadge from './RiskBadge';

const ScanTable = ({ scans }) => {
  const truncateURL = (url, maxLength = 45) => {
    if (!url) return '';
    return url.length > maxLength ? `${url.substring(0, maxLength)}...` : url;
  };

  const formatTime = (isoString) => {
    try {
      const date = new Date(isoString);
      const diffMs = new Date() - date;
      const diffMins = Math.floor(diffMs / 60000);
      
      if (diffMins < 1) return 'Just now';
      if (diffMins < 60) return `${diffMins}m ago`;
      
      const diffHours = Math.floor(diffMins / 60);
      if (diffHours < 24) return `${diffHours}h ago`;
      
      return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } catch {
      return isoString || 'Unknown';
    }
  };

  return (
    <div className="overflow-x-auto w-full bg-surface rounded-xl border border-border shadow-sm">
      <table className="min-w-full divide-y divide-border text-left text-sm">
        <thead className="bg-bg text-text uppercase text-xs font-semibold tracking-wider">
          <tr>
            <th className="px-6 py-4">URL</th>
            <th className="px-6 py-4 text-center">Risk Score</th>
            <th className="px-6 py-4">Risk Level</th>
            <th className="px-6 py-4">Prediction</th>
            <th className="px-6 py-4 text-right">Time</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border text-text">
          {scans && scans.length > 0 ? (
            scans.map((scan, idx) => (
              <tr key={idx} className="hover:bg-bg/50 transition-colors duration-150">
                <td className="px-6 py-4 font-mono text-xs break-all" title={scan.url}>
                  {truncateURL(scan.url)}
                </td>
                <td className="px-6 py-4 text-center font-bold">
                  <span className={scan.risk_score >= 50 ? 'text-red-500' : 'text-green-500'}>
                    {scan.risk_score}
                  </span>
                </td>
                <td className="px-6 py-4">
                  <RiskBadge level={scan.risk_level} />
                </td>
                <td className="px-6 py-4 font-medium uppercase tracking-wider text-xs">
                  <span className={`px-2 py-1 rounded ${scan.prediction === 'phishing' ? 'bg-red-500/10 text-red-500' : 'bg-green-500/10 text-green-500'}`}>
                    {scan.prediction}
                  </span>
                </td>
                <td className="px-6 py-4 text-right text-subtext text-xs whitespace-nowrap">
                  {formatTime(scan.timestamp)}
                </td>
              </tr>
            ))
          ) : (
            <tr>
              <td colSpan="5" className="px-6 py-12 text-center text-subtext">
                No recent scans logged yet.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
};

export default ScanTable;
