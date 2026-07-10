import React from 'react';
import { 
  BarChart, 
  Bar, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer, 
  Cell
} from 'recharts';
import { Brain, Cpu, Database, Calendar, Award } from 'lucide-react';

const ModelResults = () => {
  // 5-fold Cross Validation scores
  const cvData = [
    { fold: 'Fold 1', score: 91.43 },
    { fold: 'Fold 2', score: 90.88 },
    { fold: 'Fold 3', score: 90.23 },
    { fold: 'Fold 4', score: 90.53 },
    { fold: 'Fold 5', score: 89.17 },
  ];

  const metricsRow1 = [
    { label: 'Accuracy', value: '89.83%' },
    { label: 'Precision', value: '90.89%' },
    { label: 'Recall', value: '90.13%' },
  ];

  const metricsRow2 = [
    { label: 'F1 Score', value: '90.51%' },
    { label: 'ROC-AUC', value: '96.47%' },
    { label: 'CV Mean', value: '90.45%' },
  ];

  const colors = ['#2E86AB', '#1A3C5E', '#2A3A4A', '#8899AA', '#7F8C8D'];

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Title block */}
      <div>
        <h1 className="text-3xl font-extrabold text-text tracking-tight">Model Results</h1>
        <p className="text-subtext text-sm mt-1">Machine Learning evaluation, accuracy metrics, and cross validation performance.</p>
      </div>

      {/* Model Information Card */}
      <div className="bg-surface p-6 rounded-2xl border border-border shadow-sm">
        <h2 className="text-lg font-bold text-text mb-4 flex items-center gap-2">
          <Brain className="w-5 h-5 text-primary" />
          Model Metadata
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6 text-sm">
          <div className="flex items-center gap-3 p-4 bg-bg rounded-xl border border-border">
            <Cpu className="w-8 h-8 text-primary shrink-0" />
            <div>
              <span className="text-xs text-subtext block uppercase font-semibold">Algorithm</span>
              <strong className="text-text font-bold">XGBoost Classifier</strong>
            </div>
          </div>
          <div className="flex items-center gap-3 p-4 bg-bg rounded-xl border border-border">
            <Award className="w-8 h-8 text-primary shrink-0" />
            <div>
              <span className="text-xs text-subtext block uppercase font-semibold">Total Features</span>
              <strong className="text-text font-bold">55 URL Features</strong>
            </div>
          </div>
          <div className="flex items-center gap-3 p-4 bg-bg rounded-xl border border-border">
            <Database className="w-8 h-8 text-primary shrink-0" />
            <div>
              <span className="text-xs text-subtext block uppercase font-semibold">Dataset Size</span>
              <strong className="text-text font-bold">9,976 Samples</strong>
            </div>
          </div>
          <div className="flex items-center gap-3 p-4 bg-bg rounded-xl border border-border">
            <Calendar className="w-8 h-8 text-primary shrink-0" />
            <div>
              <span className="text-xs text-subtext block uppercase font-semibold">Last Updated</span>
              <strong className="text-text font-bold">June 18, 2026</strong>
            </div>
          </div>
        </div>
      </div>

      {/* Key Metrics Grid */}
      <div className="space-y-6">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {metricsRow1.map((m) => (
            <div key={m.label} className="bg-surface p-6 rounded-2xl border border-border shadow-sm text-center">
              <span className="text-xs text-subtext uppercase font-bold tracking-wider block mb-2">{m.label}</span>
              <h3 className="text-4xl font-extrabold text-primary">{m.value}</h3>
            </div>
          ))}
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {metricsRow2.map((m) => (
            <div key={m.label} className="bg-surface p-6 rounded-2xl border border-border shadow-sm text-center">
              <span className="text-xs text-subtext uppercase font-bold tracking-wider block mb-2">{m.label}</span>
              <h3 className="text-4xl font-extrabold text-primary">{m.value}</h3>
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        
        {/* Cross Validation Chart */}
        <div className="bg-surface p-6 rounded-2xl border border-border shadow-sm">
          <h2 className="text-lg font-bold text-text mb-4">5-Fold Cross Validation</h2>
          <div className="h-[280px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={cvData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border)" opacity={0.5} />
                <XAxis dataKey="fold" stroke="var(--color-subtext)" fontSize={11} tickLine={false} />
                <YAxis stroke="var(--color-subtext)" fontSize={11} tickLine={false} domain={[85, 95]} />
                <Tooltip 
                  contentStyle={{ 
                    backgroundColor: 'var(--color-surface)', 
                    borderColor: 'var(--color-border)',
                    color: 'var(--color-text)',
                    borderRadius: '12px'
                  }} 
                />
                <Bar dataKey="score" fill="#2E86AB" radius={[8, 8, 0, 0]} maxBarSize={45}>
                  {cvData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={colors[index % colors.length]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Confusion Matrix */}
        <div className="bg-surface p-6 rounded-2xl border border-border shadow-sm flex flex-col justify-between">
          <div>
            <h2 className="text-lg font-bold text-text mb-2">Confusion Matrix</h2>
            <p className="text-xs text-subtext mb-6">Evaluation sample breakdown from model testing split.</p>
            
            <div className="grid grid-cols-3 gap-2 max-w-md mx-auto text-center text-xs font-semibold select-none">
              {/* Empty upper corner */}
              <div></div>
              <div className="text-text font-bold uppercase tracking-wider py-2">Pred Legitimate</div>
              <div className="text-text font-bold uppercase tracking-wider py-2">Pred Phishing</div>

              {/* Row 1 */}
              <div className="text-text font-bold uppercase tracking-wider flex items-center justify-center">
                Actual Legit
              </div>
              <div className="bg-green-500/10 dark:bg-green-500/20 border border-green-500/20 rounded-xl p-4 flex flex-col justify-center">
                <span className="text-green-500 text-lg font-bold">4,480</span>
                <span className="text-[10px] text-subtext uppercase">True Neg (TN)</span>
              </div>
              <div className="bg-red-500/10 dark:bg-red-500/20 border border-red-500/20 rounded-xl p-4 flex flex-col justify-center">
                <span className="text-red-500 text-lg font-bold">450</span>
                <span className="text-[10px] text-subtext uppercase">False Pos (FP)</span>
              </div>

              {/* Row 2 */}
              <div className="text-text font-bold uppercase tracking-wider flex items-center justify-center">
                Actual Phish
              </div>
              <div className="bg-red-500/10 dark:bg-red-500/20 border border-red-500/20 rounded-xl p-4 flex flex-col justify-center">
                <span className="text-red-500 text-lg font-bold">565</span>
                <span className="text-[10px] text-subtext uppercase">False Neg (FN)</span>
              </div>
              <div className="bg-green-500/10 dark:bg-green-500/20 border border-green-500/20 rounded-xl p-4 flex flex-col justify-center">
                <span className="text-green-500 text-lg font-bold">4,481</span>
                <span className="text-[10px] text-subtext uppercase">True Pos (TP)</span>
              </div>
            </div>
          </div>

          <div className="text-center text-[10px] text-subtext mt-6">
            Note: Values are updated manually after performing full model training runs.
          </div>
        </div>

      </div>
    </div>
  );
};

export default ModelResults;
