import React, { useState, useEffect, useCallback } from 'react';
import client from '../api/client';
import { Search, Trash2, ShieldAlert, CheckCircle, Clock, AlertCircle, RefreshCw } from 'lucide-react';

const FlaggedDomains = () => {
  const [domains, setDomains] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [activeTab, setActiveTab] = useState('All'); // 'All', 'Confirmed', 'Pending'
  const [currentPage, setCurrentPage] = useState(1);
  const rowsPerPage = 20;

  // Deleting domain state for triggering fade transitions
  const [deletingDomain, setDeletingDomain] = useState(null);

  const fetchFlaggedDomains = useCallback(async () => {
    try {
      setLoading(true);
      setError('');
      const response = await client.get('/admin/flagged');
      setDomains(response.data || []);
    } catch (err) {
      console.error('Error fetching flagged domains:', err);
      setError('Failed to load flagged domains. Retrying in 5s...');
      setTimeout(fetchFlaggedDomains, 5000);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchFlaggedDomains();
  }, [fetchFlaggedDomains]);

  const handleDelete = async (domain) => {
    const confirmed = window.confirm(`Are you sure you want to remove ${domain} from the community blacklist?`);
    if (!confirmed) return;

    try {
      setError('');
      // Trigger deletion visual state
      setDeletingDomain(domain);
      
      // Delay endpoint invocation slightly to let local fade animation play out
      await new Promise(resolve => setTimeout(resolve, 300));
      await client.delete(`/admin/flagged/${domain}`);

      // Filter out domain from state
      setDomains(prev => prev.filter(d => d.domain !== domain));
    } catch (err) {
      console.error('Failed to unflag domain:', err);
      setError('Failed to delete flagged domain. Please try again.');
    } finally {
      setDeletingDomain(null);
    }
  };

  // Filter domains based on active tab & query search
  const filteredDomains = domains.filter((item) => {
    const matchesSearch = item.domain.toLowerCase().includes(searchQuery.toLowerCase());
    
    if (activeTab === 'Confirmed') {
      return matchesSearch && item.confirmed;
    }
    if (activeTab === 'Pending') {
      return matchesSearch && !item.confirmed;
    }
    return matchesSearch;
  });

  // Pagination calculation
  const totalPages = Math.ceil(filteredDomains.length / rowsPerPage) || 1;
  const startIndex = (currentPage - 1) * rowsPerPage;
  const paginatedDomains = filteredDomains.slice(startIndex, startIndex + rowsPerPage);

  // Reset page when filter tab or search changes
  useEffect(() => {
    setCurrentPage(1);
  }, [activeTab, searchQuery]);

  const formatDate = (isoString) => {
    try {
      if (!isoString) return 'N/A';
      const date = new Date(isoString);
      return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
    } catch {
      return isoString || 'N/A';
    }
  };

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Title block */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <h1 className="text-3xl font-extrabold text-text tracking-tight">Flagged Domains</h1>
          <p className="text-subtext text-sm mt-1">Review and manage community blacklist and pending watch-list entries.</p>
        </div>
        {error && (
          <div className="p-3 bg-red-500/10 border border-red-500/20 text-red-500 text-sm rounded-xl flex items-center gap-2">
            <AlertCircle className="w-5 h-5 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Controls Row: Search & Tabs */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-surface p-4 rounded-2xl border border-border shadow-sm">
        
        {/* Filter Tabs */}
        <div className="flex bg-bg p-1.5 rounded-xl border border-border shrink-0 select-none">
          {['All', 'Confirmed', 'Pending'].map((tab) => (
            <button
              key={tab}
              onClick={() => setActiveTab(tab)}
              className={`px-4 py-2 rounded-lg text-sm font-semibold transition-all duration-200 ${
                activeTab === tab 
                  ? 'bg-surface text-text shadow-sm' 
                  : 'text-subtext hover:text-text'
              }`}
            >
              {tab}
            </button>
          ))}
        </div>

        {/* Search Bar */}
        <div className="relative w-full md:max-w-md">
          <span className="absolute inset-y-0 left-0 pl-3.5 flex items-center text-subtext">
            <Search className="w-4 h-4" />
          </span>
          <input
            type="text"
            placeholder="Search flagged domains..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-bg border border-border text-text rounded-xl py-2 pl-10 pr-4 text-sm focus:outline-none focus:border-primary transition-all"
          />
        </div>
      </div>

      {/* Flagged Domains Table */}
      {loading ? (
        <div className="flex flex-col items-center justify-center min-h-[40vh] gap-3">
          <RefreshCw className="w-8 h-8 text-primary animate-spin" />
          <span className="text-subtext text-sm">Loading blacklist...</span>
        </div>
      ) : (
        <div className="overflow-x-auto w-full bg-surface rounded-xl border border-border shadow-sm">
          <table className="min-w-full divide-y divide-border text-left text-sm">
            <thead className="bg-bg text-text uppercase text-xs font-semibold tracking-wider">
              <tr>
                <th className="px-6 py-4">Domain</th>
                <th className="px-6 py-4 text-center">Risk Score</th>
                <th className="px-6 py-4 text-center">Times Reported</th>
                <th className="px-6 py-4">First Seen</th>
                <th className="px-6 py-4">Status</th>
                <th className="px-6 py-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border text-text">
              {paginatedDomains.length > 0 ? (
                paginatedDomains.map((item) => (
                  <tr 
                    key={item.domain} 
                    className={`hover:bg-bg/50 transition-all duration-300 ${
                      deletingDomain === item.domain ? 'opacity-0 scale-95 duration-300' : 'opacity-100 scale-100'
                    }`}
                  >
                    <td className="px-6 py-4 font-mono font-medium text-xs break-all">
                      {item.domain}
                    </td>
                    <td className="px-6 py-4 text-center font-extrabold text-red-500">
                      {item.risk_score || 100}
                    </td>
                    <td className="px-6 py-4 text-center font-semibold text-text">
                      {item.times_reported || 1}
                    </td>
                    <td className="px-6 py-4 text-subtext text-xs whitespace-nowrap">
                      {formatDate(item.first_seen)}
                    </td>
                    <td className="px-6 py-4">
                      {item.confirmed ? (
                        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-semibold bg-green-500/10 text-green-500 border border-green-500/20">
                          <CheckCircle className="w-3.5 h-3.5" />
                          Confirmed
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-semibold bg-yellow-500/10 text-yellow-500 border border-yellow-500/20">
                          <Clock className="w-3.5 h-3.5" />
                          Pending
                        </span>
                      )}
                    </td>
                    <td className="px-6 py-4 text-right whitespace-nowrap">
                      <button
                        onClick={() => handleDelete(item.domain)}
                        className="text-subtext hover:text-red-500 p-2 rounded-lg hover:bg-red-500/10 transition-colors"
                        title="Remove threat definition"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan="6" className="px-6 py-12 text-center text-subtext">
                    No flagged domains yet
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Pagination controls */}
      {!loading && totalPages > 1 && (
        <div className="flex items-center justify-between border-t border-border pt-4 select-none">
          <span className="text-xs text-subtext">
            Showing <strong className="text-text">{startIndex + 1}</strong> to{' '}
            <strong className="text-text">
              {Math.min(startIndex + rowsPerPage, filteredDomains.length)}
            </strong>{' '}
            of <strong className="text-text">{filteredDomains.length}</strong> items
          </span>
          <div className="flex gap-2">
            <button
              onClick={() => setCurrentPage(prev => Math.max(prev - 1, 1))}
              disabled={currentPage === 1}
              className="px-3.5 py-2 bg-surface text-text border border-border text-sm font-semibold rounded-lg hover:bg-bg disabled:opacity-40 transition-colors"
            >
              Previous
            </button>
            <button
              onClick={() => setCurrentPage(prev => Math.min(prev + 1, totalPages))}
              disabled={currentPage === totalPages}
              className="px-3.5 py-2 bg-surface text-text border border-border text-sm font-semibold rounded-lg hover:bg-bg disabled:opacity-40 transition-colors"
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
};

export default FlaggedDomains;
