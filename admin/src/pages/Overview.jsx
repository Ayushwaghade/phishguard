import React, { useState, useEffect, useCallback } from 'react';
import client from '../api/client';
import StatCard from '../components/StatCard';
import ScanTable from '../components/ScanTable';
import { 
  Scan, 
  ShieldAlert, 
  MessageSquare, 
  Globe, 
  TrendingUp, 
  AlertCircle,
  RefreshCw
} from 'lucide-react';
import { 
  LineChart, 
  Line, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer,
  Legend
} from 'recharts';

const Overview = () => {
  const [stats, setStats] = useState(null);
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [retryCount, setRetryCount] = useState(0);

  const fetchOverviewData = useCallback(async () => {
    try {
      setError('');
      // Run requests in parallel
      const [statsRes, scansRes] = await Promise.all([
        client.get('/admin/stats'),
        client.get('/admin/scans')
      ]);

      setStats(statsRes.data);
      setScans(scansRes.data);
      setLoading(false);
    } catch (err) {
      console.error('Error fetching overview data:', err);
      setError('Failed to load data. Retrying...');
      setLoading(false);
      // Auto-retry after 5 seconds
      setTimeout(() => {
        setRetryCount(prev => prev + 1);
      }, 5000);
    }
  }, []);

  // Fetch initial data or when retry triggers
  useEffect(() => {
    fetchOverviewData();
  }, [fetchOverviewData, retryCount]);

  // Set up 30 seconds auto-refresh loop for recent scans
  useEffect(() => {
    const interval = setInterval(async () => {
      try {
        const scansRes = await client.get('/admin/scans');
        setScans(scansRes.data);
      } catch (err) {
        console.error('Auto-refresh scans failed:', err);
      }
    }, 30000);

    return () => clearInterval(interval);
  }, []);

  if (loading && !stats) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[60vh] gap-3">
        <RefreshCw className="w-8 h-8 text-primary animate-spin" />
        <span className="text-subtext text-sm font-medium">Loading system metrics...</span>
      </div>
    );
  }

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Page Title & Error Banner */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <h1 className="text-3xl font-extrabold text-text tracking-tight">Overview</h1>
          <p className="text-subtext text-sm mt-1">Real-time statistics & threat detection overview.</p>
        </div>
        {error && (
          <div className="p-3 bg-red-500/10 border border-red-500/20 text-red-500 text-sm rounded-xl flex items-center gap-2">
            <AlertCircle className="w-5 h-5 shrink-0 animate-pulse" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Stat Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
        <StatCard
          title="Total Scans"
          value={stats?.total_scans ?? 0}
          icon={<Scan className="w-6 h-6" />}
          color="blue"
        />
        <StatCard
          title="Threats Caught"
          value={stats?.threats_caught ?? 0}
          icon={<ShieldAlert className="w-6 h-6" />}
          color="red"
        />
        <StatCard
          title="Feedback Received"
          value={stats?.feedback_received ?? 0}
          icon={<MessageSquare className="w-6 h-6" />}
          color="yellow"
        />
        <StatCard
          title="Flagged Domains"
          value={stats?.flagged_domains ?? 0}
          icon={<Globe className="w-6 h-6" />}
          color="orange"
        />
      </div>

      {/* Charts Section */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Main threats over time chart */}
        <div className="bg-surface p-6 rounded-2xl border border-border shadow-sm lg:col-span-2">
          <div className="flex items-center justify-between mb-6">
            <div className="flex items-center gap-2">
              <TrendingUp className="w-5 h-5 text-primary" />
              <h2 className="text-lg font-bold text-text">Threats & Safe Scans Over Time</h2>
            </div>
            <span className="text-xs text-subtext bg-bg px-2.5 py-1.5 rounded-lg font-medium">Last 7 Days</span>
          </div>
          <div className="h-[300px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={stats?.threats_over_time || []} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border)" opacity={0.5} />
                <XAxis 
                  dataKey="date" 
                  stroke="var(--color-subtext)" 
                  fontSize={11} 
                  tickLine={false}
                />
                <YAxis 
                  stroke="var(--color-subtext)" 
                  fontSize={11} 
                  tickLine={false}
                  allowDecimals={false}
                />
                <Tooltip 
                  contentStyle={{ 
                    backgroundColor: 'var(--color-surface)', 
                    borderColor: 'var(--color-border)',
                    color: 'var(--color-text)',
                    borderRadius: '12px'
                  }} 
                />
                <Legend verticalAlign="top" height={36} iconType="circle" />
                <Line 
                  name="Threats (Dangerous)" 
                  type="monotone" 
                  dataKey="threats" 
                  stroke="#ef4444" 
                  strokeWidth={3} 
                  activeDot={{ r: 8 }} 
                  dot={{ strokeWidth: 2, r: 4 }}
                />
                <Line 
                  name="Safe Scans" 
                  type="monotone" 
                  dataKey="safe" 
                  stroke="#22c55e" 
                  strokeWidth={3} 
                  activeDot={{ r: 8 }} 
                  dot={{ strokeWidth: 2, r: 4 }}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Live System Status Block */}
        <div className="bg-surface p-6 rounded-2xl border border-border shadow-sm flex flex-col justify-between">
          <div>
            <h2 className="text-lg font-bold text-text mb-4">Pipeline Health</h2>
            <div className="space-y-4">
              <div className="flex justify-between items-center py-2 border-b border-border">
                <span className="text-sm text-subtext">FastAPI Backend</span>
                <span className="flex items-center gap-1.5 text-xs font-semibold text-green-500 bg-green-500/10 px-2 py-1 rounded">
                  <span className="w-1.5 h-1.5 rounded-full bg-green-500 animate-ping"></span>
                  ONLINE
                </span>
              </div>
              <div className="flex justify-between items-center py-2 border-b border-border">
                <span className="text-sm text-subtext">XGBoost ML Predictor</span>
                <span className="text-xs font-semibold text-green-500 bg-green-500/10 px-2 py-1 rounded">
                  LOADED
                </span>
              </div>
              <div className="flex justify-between items-center py-2 border-b border-border">
                <span className="text-sm text-subtext">MongoDB Connection</span>
                <span className="text-xs font-semibold text-green-500 bg-green-500/10 px-2 py-1 rounded">
                  CONNECTED
                </span>
              </div>
              <div className="flex justify-between items-center py-2">
                <span className="text-sm text-subtext">Threat Protection Mode</span>
                <span className="text-xs font-bold text-primary bg-primary/10 px-2 py-1 rounded uppercase">
                  ACTIVE
                </span>
              </div>
            </div>
          </div>
          <div className="bg-bg p-4 rounded-xl mt-6">
            <span className="text-xs font-bold text-subtext uppercase tracking-wider block mb-1">Quick Note</span>
            <p className="text-xs text-subtext leading-relaxed">
              The community threat loop is fully automated. Reported domains hitting $\ge 3$ unique reports will instantly move to the blocklist.
            </p>
          </div>
        </div>
      </div>

      {/* Scans Table section */}
      <div className="space-y-4">
        <div className="flex justify-between items-center">
          <h2 className="text-xl font-bold text-text">Recent Scan Activity</h2>
          <span className="text-xs text-subtext flex items-center gap-1.5">
            <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            Auto-refreshes every 30s
          </span>
        </div>
        <ScanTable scans={scans} />
      </div>
    </div>
  );
};

export default Overview;
