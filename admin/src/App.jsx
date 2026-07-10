import React, { useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import ProtectedRoute from './components/ProtectedRoute';
import Sidebar from './components/Sidebar';
import Login from './pages/Login';
import Overview from './pages/Overview';
import FlaggedDomains from './pages/FlaggedDomains';
import UserFeedback from './pages/UserFeedback';
import ModelResults from './pages/ModelResults';
import DomainInspector from './pages/DomainInspector';

// Layout wrapper for all protected administrative pages
const AdminLayout = ({ children }) => {
  return (
    <div className="min-h-screen bg-bg text-text transition-colors duration-300 flex">
      {/* Navigation Left Sidebar */}
      <Sidebar />

      {/* Main Administrative Console Scroll Area */}
      <main className="flex-1 ml-16 md:ml-60 p-6 min-h-screen overflow-x-hidden transition-all duration-300">
        {children}
      </main>
    </div>
  );
};

function App() {
  // Synchronize dark/light theme with root html element on initial mount
  useEffect(() => {
    const savedTheme = localStorage.getItem('phishguard_theme');
    const isDark = savedTheme !== null ? savedTheme === 'dark' : true;
    if (isDark) {
      document.documentElement.classList.add('dark');
    } else {
      document.documentElement.classList.remove('dark');
    }
  }, []);

  return (
    <Router>
      <Routes>
        {/* Public auth route */}
        <Route path="/login" element={<Login />} />

        {/* Protected administrative routes */}
        <Route
          path="/"
          element={
            <ProtectedRoute>
              <AdminLayout>
                <Overview />
              </AdminLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/flagged"
          element={
            <ProtectedRoute>
              <AdminLayout>
                <FlaggedDomains />
              </AdminLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/feedback"
          element={
            <ProtectedRoute>
              <AdminLayout>
                <UserFeedback />
              </AdminLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/model"
          element={
            <ProtectedRoute>
              <AdminLayout>
                <ModelResults />
              </AdminLayout>
            </ProtectedRoute>
          }
        />
        <Route
          path="/inspect"
          element={
            <ProtectedRoute>
              <AdminLayout>
                <DomainInspector />
              </AdminLayout>
            </ProtectedRoute>
          }
        />

        {/* Fallback routing */}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Router>
  );
}

export default App;
