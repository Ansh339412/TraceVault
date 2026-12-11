import React from 'react';

type Tone = 'neutral' | 'blue' | 'green' | 'amber' | 'red';

const toneClasses: Record<Tone, string> = {
  neutral: 'bg-[#1b2230] text-[#93a1b5] border-[#293448]',
  blue: 'bg-blue-500/12 text-blue-300 border-blue-500/30',
  green: 'bg-emerald-500/12 text-emerald-300 border-emerald-500/30',
  amber: 'bg-amber-500/12 text-amber-300 border-amber-500/30',
  red: 'bg-red-500/12 text-red-300 border-red-500/30',
};

export const StatusBadge: React.FC<{
  label: string;
  tone?: Tone;
  className?: string;
}> = ({ label, tone = 'neutral', className = '' }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 text-xs font-medium rounded border ${toneClasses[tone]} ${className}`}
  >
    {label}
  </span>
);
