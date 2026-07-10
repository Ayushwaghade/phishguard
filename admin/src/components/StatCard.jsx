import React from 'react';

const StatCard = ({ title, value, icon, color = 'blue' }) => {
  const colorStyles = {
    blue: {
      bg: 'bg-blue-500/10 dark:bg-blue-400/10',
      text: 'text-blue-600 dark:text-blue-400',
      border: 'border-l-4 border-blue-500',
    },
    red: {
      bg: 'bg-red-500/10 dark:bg-red-400/10',
      text: 'text-red-600 dark:text-red-400',
      border: 'border-l-4 border-red-500',
    },
    yellow: {
      bg: 'bg-yellow-500/10 dark:bg-yellow-400/10',
      text: 'text-yellow-600 dark:text-yellow-400',
      border: 'border-l-4 border-yellow-500',
    },
    orange: {
      bg: 'bg-orange-500/10 dark:bg-orange-400/10',
      text: 'text-orange-600 dark:text-orange-400',
      border: 'border-l-4 border-orange-500',
    },
  };

  const style = colorStyles[color] || colorStyles.blue;

  return (
    <div className={`bg-surface p-6 rounded-xl border border-border shadow-sm flex flex-col justify-between transition-all duration-300 hover:shadow-md ${style.border}`}>
      <div className="flex justify-between items-start mb-4">
        <div>
          <span className="text-sm font-semibold text-subtext uppercase tracking-wider">{title}</span>
          <h3 className="text-3xl font-extrabold text-text mt-1">{value !== undefined ? value.toLocaleString() : 0}</h3>
        </div>
        <div className={`p-3 rounded-lg ${style.bg} ${style.text}`}>
          {icon}
        </div>
      </div>
    </div>
  );
};

export default StatCard;
