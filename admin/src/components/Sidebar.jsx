import React, { useState, useEffect } from 'react';
import { NavLink, useNavigate, useLocation } from 'react-router-dom';
import { 
  ShieldCheck, 
  LayoutDashboard, 
  ShieldAlert, 
  MessageSquare, 
  Cpu, 
  Sun, 
  Moon, 
  LogOut,
  Eye 
} from 'lucide-react';

const Sidebar = () => {
  const navigate = useNavigate();
  const location = useLocation();
  const [isDark, setIsDark] = useState(() => {
    const saved = localStorage.getItem('phishguard_theme');
    return saved !== null ? saved === 'dark' : true; // Default to dark mode
  });

  useEffect(() => {
    if (isDark) {
      document.documentElement.classList.add('dark');
      localStorage.setItem('phishguard_theme', 'dark');
    } else {
      document.documentElement.classList.remove('dark');
      localStorage.setItem('phishguard_theme', 'light');
    }
  }, [isDark]);

  const handleLogout = () => {
    localStorage.removeItem('phishguard_admin_key');
    navigate('/login');
  };

  const navItems = [
    { name: 'Overview', path: '/', icon: LayoutDashboard },
    { name: 'Flagged Domains', path: '/flagged', icon: ShieldAlert },
    { name: 'Domain Inspector', path: '/inspect', icon: Eye },
    { name: 'User Feedback', path: '/feedback', icon: MessageSquare },
    { name: 'Model Results', path: '/model', icon: Cpu },
  ];

  return (
    <aside className="w-16 md:w-60 h-screen bg-surface border-r border-border flex flex-col justify-between fixed left-0 top-0 transition-all duration-300 z-50">
      <div>
        {/* Header Area */}
        <div className="flex items-center justify-between p-4 border-b border-border h-16">
          <div className="flex items-center gap-3 overflow-hidden">
            <ShieldCheck className="w-8 h-8 text-primary shrink-0" />
            <div className="hidden md:block select-none">
              <h1 className="font-bold text-text text-sm leading-tight">PhishGuard AI</h1>
              <span className="text-xs text-subtext font-medium">Admin Panel</span>
            </div>
          </div>
          {/* Theme Toggle in top-right corner of sidebar */}
          <button
            onClick={() => setIsDark(!isDark)}
            className="p-1.5 rounded-lg bg-bg hover:bg-border text-subtext hover:text-text transition-colors duration-200 hidden md:block"
            title={isDark ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
          >
            {isDark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </div>

        {/* Navigation items */}
        <nav className="p-2 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = location.pathname === item.path;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                className={({ isActive }) => `
                  flex items-center gap-3 px-3 py-3 rounded-lg text-sm font-medium transition-all duration-200
                  ${isActive 
                    ? 'bg-primary/10 text-primary border-l-4 border-primary rounded-l-none' 
                    : 'text-subtext hover:bg-bg hover:text-text'}
                `}
              >
                <Icon className="w-5 h-5 shrink-0" />
                <span className="hidden md:inline overflow-hidden whitespace-nowrap">{item.name}</span>
              </NavLink>
            );
          })}
        </nav>
      </div>

      {/* Footer Area */}
      <div className="p-2 border-t border-border space-y-1">
        {/* Theme Toggle shown on mobile when main toggle is collapsed */}
        <button
          onClick={() => setIsDark(!isDark)}
          className="w-full flex items-center justify-center p-3 rounded-lg text-subtext hover:bg-bg hover:text-text md:hidden transition-colors"
          title={isDark ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
        >
          {isDark ? <Sun className="w-5 h-5" /> : <Moon className="w-5 h-5" />}
        </button>

        <button
          onClick={handleLogout}
          className="w-full flex items-center gap-3 px-3 py-3 rounded-lg text-sm font-medium text-subtext hover:bg-red-500/10 hover:text-red-500 transition-all duration-200"
        >
          <LogOut className="w-5 h-5 shrink-0" />
          <span className="hidden md:inline overflow-hidden whitespace-nowrap">Logout</span>
        </button>
      </div>
    </aside>
  );
};

export default Sidebar;
