import React, { useState, useEffect, useCallback } from 'react';
import client from '../api/client';
import { Search, CheckCircle2, XCircle, AlertCircle, RefreshCw } from 'lucide-react';

const UserFeedback = () => {
  const [feedbackList, setFeedbackList] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [activeTab, setActiveTab] = useState('All'); // 'All', 'Correct', 'Wrong'
  const [currentPage, setCurrentPage] = useState(1);
  const rowsPerPage = 20;

  const fetchFeedback = useCallback(async () => {
    try {
      setLoading(true);
      setError('');
      const response = await client.get('/admin/feedback');
      setFeedbackList(response.data || []);
    } catch (err) {
      console.error('Error fetching feedback:', err);
      setError('Failed to load user feedback logs. Retrying in 5s...');
      setTimeout(fetchFeedback, 5000);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchFeedback();
  }, [fetchFeedback]);

  // Filter feedback
  const filteredFeedback = feedbackList.filter((item) => {
    const matchesSearch = item.url.toLowerCase().includes(searchQuery.toLowerCase());
    const isCorrect = item.user_feedback === 'correct';

    if (activeTab === 'Correct') {
      return matchesSearch && isCorrect;
    }
    if (activeTab === 'Wrong') {
      return matchesSearch && !isCorrect;
    }
    return matchesSearch;
  });

  // Pagination calculation
  const totalPages = Math.ceil(filteredFeedback.length / rowsPerPage) || 1;
  const startIndex = (currentPage - 1) * rowsPerPage;
  const paginatedFeedback = filteredFeedback.slice(startIndex, startIndex + rowsPerPage);

  // Reset page on tab/search change
  useEffect(() => {
    setCurrentPage(1);
  }, [activeTab, searchQuery]);

  const formatDate = (isoString) => {
    try {
      if (!isoString) return 'N/A';
      const date = new Date(isoString);
      return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    } catch {
      return isoString || 'N/A';
    }
  };

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Page Title & Error Banner */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <h1 className="text-3xl font-extrabold text-text tracking-tight">User Feedback</h1>
          <p className="text-subtext text-sm mt-1">Review validation and false-positive/negative corrections submitted by users.</p>
        </div>
        {error && (
          <div className="p-3 bg-red-500/10 border border-red-500/20 text-red-500 text-sm rounded-xl flex items-center gap-2">
            <AlertCircle className="w-5 h-5 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Controls Row: Search & Filters */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-surface p-4 rounded-2xl border border-border shadow-sm">
        
        {/* Filter Tabs */}
        <div className="flex bg-bg p-1.5 rounded-xl border border-border shrink-0 select-none">
          {['All', 'Correct', 'Wrong'].map((tab) => (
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

        {/* Search Input */}
        <div className="relative w-full md:max-w-md">
          <span className="absolute inset-y-0 left-0 pl-3.5 flex items-center text-subtext">
            <Search className="w-4 h-4" />
          </span>
          <input
            type="text"
            placeholder="Search by URL..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-bg border border-border text-text rounded-xl py-2 pl-10 pr-4 text-sm focus:outline-none focus:border-primary transition-all"
          />
        </div>
      </div>

      {/* Feedback Logs Table */}
      {loading ? (
        <div className="flex flex-col items-center justify-center min-h-[40vh] gap-3">
          <RefreshCw className="w-8 h-8 text-primary animate-spin" />
          <span className="text-subtext text-sm">Loading logs...</span>
        </div>
      ) : (
        <div className="overflow-x-auto w-full bg-surface rounded-xl border border-border shadow-sm">
          <table className="min-w-full divide-y divide-border text-left text-sm">
            <thead className="bg-bg text-text uppercase text-xs font-semibold tracking-wider">
              <tr>
                <th className="px-6 py-4">URL</th>
                <th className="px-6 py-4">Predicted Label</th>
                <th className="px-6 py-4">Correct Label</th>
                <th className="px-6 py-4">User Feedback</th>
                <th className="px-6 py-4 text-right">Time Reported</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border text-text">
              {paginatedFeedback.length > 0 ? (
                paginatedFeedback.map((item, idx) => {
                  const isCorrect = item.user_feedback === 'correct';
                  return (
                    <tr 
                      key={idx} 
                      className={`transition-colors duration-150 ${
                        isCorrect 
                          ? 'hover:bg-green-500/5 dark:hover:bg-green-500/10' 
                          : 'hover:bg-red-500/5 dark:hover:bg-red-500/10'
                      }`}
                    >
                      <td className="px-6 py-4 font-mono text-xs break-all" title={item.url}>
                        {item.url}
                      </td>
                      <td className="px-6 py-4 font-medium uppercase tracking-wider text-xs">
                        <span className={`px-2.5 py-1 rounded-md ${
                          item.predicted_label === 'phishing' 
                            ? 'bg-red-500/10 text-red-500' 
                            : 'bg-green-500/10 text-green-500'
                        }`}>
                          {item.predicted_label}
                        </span>
                      </td>
                      <td className="px-6 py-4 font-medium uppercase tracking-wider text-xs">
                        <span className={`px-2.5 py-1 rounded-md ${
                          item.correct_label === 'phishing' 
                            ? 'bg-red-500/10 text-red-500' 
                            : 'bg-green-500/10 text-green-500'
                        }`}>
                          {item.correct_label}
                        </span>
                      </td>
                      <td className="px-6 py-4">
                        {isCorrect ? (
                          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-semibold bg-green-500/10 text-green-500 border border-green-500/20 select-none">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            Correct ✅
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-xs font-semibold bg-red-500/10 text-red-500 border border-red-500/20 select-none">
                            <XCircle className="w-3.5 h-3.5" />
                            Wrong ❌
                          </span>
                        )}
                      </td>
                      <td className="px-6 py-4 text-right text-subtext text-xs whitespace-nowrap">
                        {formatDate(item.timestamp)}
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan="5" className="px-6 py-12 text-center text-subtext">
                    No feedback received yet
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Pagination component */}
      {!loading && totalPages > 1 && (
        <div className="flex items-center justify-between border-t border-border pt-4 select-none">
          <span className="text-xs text-subtext">
            Showing <strong className="text-text">{startIndex + 1}</strong> to{' '}
            <strong className="text-text">
              {Math.min(startIndex + rowsPerPage, filteredFeedback.length)}
            </strong>{' '}
            of <strong className="text-text">{filteredFeedback.length}</strong> items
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

export default UserFeedback;
