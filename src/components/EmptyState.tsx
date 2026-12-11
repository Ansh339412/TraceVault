import React from 'react';

export const EmptyState: React.FC<{
  icon: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ icon, title, description, action }) => (
  <div className="tv-panel p-10 flex flex-col items-center justify-center text-center max-w-xl mx-auto my-8">
    <div className="w-12 h-12 rounded-lg bg-[#171f2e] border border-[#253145] flex items-center justify-center text-blue-400 mb-4">
      {icon}
    </div>
    <h3 className="text-base font-semibold text-[#e6ebf2] mb-1.5">{title}</h3>
    <p className="text-sm text-[#93a1b5] leading-relaxed mb-5">{description}</p>
    {action}
  </div>
);
