import React from 'react';

const RiskBadge = ({ level }) => {
  const badgeConfig = {
    dangerous: {
      bg: 'bg-red-600 dark:bg-red-500 text-white',
      label: '🔴 Dangerous',
    },
    suspicious: {
      bg: 'bg-orange-500 dark:bg-orange-400 text-white',
      label: '⚠️ Suspicious',
    },
    safe: {
      bg: 'bg-green-600 dark:bg-green-500 text-white',
      label: '✅ Safe',
    },
  };

  const current = badgeConfig[level] || badgeConfig.safe;

  return (
    <span className={`inline-flex items-center px-2.5 py-1.5 rounded-full text-xs font-semibold uppercase tracking-wider shadow-sm select-none ${current.bg}`}>
      {current.label}
    </span>
  );
};

export default RiskBadge;
