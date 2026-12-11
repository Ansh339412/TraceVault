import React, { useEffect, useState } from 'react';
import { CalendarClock, Save, Info } from 'lucide-react';
import { AppShell } from '@/components/AppShell';
import { StatusBadge } from '@/components/StatusBadge';
import { vaultApi } from '@/lib/tauri';
import { formatTimestamp } from '@/lib/format';
import { useVault } from '@/state/VaultContext';
import type { ScheduledJobRecord } from '@/types/vault';

export const ScheduledJobsPage: React.FC = () => {
  const { timezone } = useVault();
  const [jobs, setJobs] = useState<ScheduledJobRecord[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const load = async () => {
    const list = await vaultApi.listScheduledJobs();
    setJobs(list);
  };

  useEffect(() => {
    void load();
  }, []);

  const handleSave = async (job: ScheduledJobRecord, syncOs: boolean) => {
    setMsg(null);
    setErr(null);
    try {
      await vaultApi.updateScheduledJob(
        job.id,
        job.interval_hours,
        job.enabled,
        job.target_path,
        syncOs
      );
      setMsg(
        syncOs
          ? `Saved '${job.name}' and synchronized with Windows Task Scheduler (${job.windows_task_name}).`
          : `Saved schedule configuration for '${job.name}'.`
      );
      await load();
    } catch (e) {
      setErr(String(e));
    }
  };

  const updateLocal = (id: string, patch: Partial<ScheduledJobRecord>) => {
    setJobs((prev) => prev.map((j) => (j.id === id ? { ...j, ...patch } : j)));
  };

  return (
    <AppShell
      title="Scheduled Jobs Manager"
      subtitle="Native Windows Task Scheduler integration for offline inbox processing, integrity verification, and encrypted backups"
    >
      <div className="mb-5 p-4 rounded-md bg-blue-500/8 border border-blue-500/25 text-xs text-blue-200 flex items-start gap-2.5">
        <Info size={16} className="text-blue-400 shrink-0 mt-0.5" />
        <div className="leading-relaxed">
          Scheduled import jobs monitor your local <code className="font-mono-code">Import_Inbox/WhatsApp</code> and{' '}
          <code className="font-mono-code">Import_Inbox/Instagram</code> folders for user-provided
          official export files. TraceVault never attempts unauthorized live syncing or scraping of
          WhatsApp or Instagram servers. Tasks run transparently under your Windows user account via{' '}
          <code className="font-mono-code">schtasks.exe</code>.
        </div>
      </div>

      {msg && (
        <div className="mb-4 p-3 rounded bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-200">
          {msg}
        </div>
      )}
      {err && (
        <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-200">
          {err}
        </div>
      )}

      <div className="space-y-3.5">
        {jobs.map((job) => (
          <div key={job.id} className="tv-panel p-5 space-y-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <CalendarClock size={16} className="text-blue-400" />
                <div>
                  <div className="text-sm font-semibold text-[#e6ebf2]">{job.name}</div>
                  <div className="text-[11px] font-mono-code text-[#64748b]">
                    Task Name: {job.windows_task_name} · Type: {job.job_type}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <StatusBadge
                  label={job.registered_in_os ? 'Registered in Windows Scheduler' : 'Not Registered in OS'}
                  tone={job.registered_in_os ? 'green' : 'neutral'}
                />
                <StatusBadge label={job.enabled ? 'Enabled' : 'Disabled'} tone={job.enabled ? 'blue' : 'neutral'} />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              <div>
                <label className="block text-[#93a1b5] mb-1">Interval (Hours)</label>
                <input
                  type="number"
                  min={1}
                  max={720}
                  value={job.interval_hours}
                  onChange={(e) =>
                    updateLocal(job.id, { interval_hours: Math.max(1, Number(e.target.value) || 1) })
                  }
                  className="tv-input w-full"
                />
              </div>
              <div>
                <label className="block text-[#93a1b5] mb-1">External Target Path (Optional)</label>
                <input
                  type="text"
                  value={job.target_path ?? ''}
                  onChange={(e) => updateLocal(job.id, { target_path: e.target.value || null })}
                  placeholder="e.g. E:\TraceVault_Backups"
                  className="tv-input w-full"
                />
              </div>
              <div className="flex items-end">
                <label className="flex items-center gap-2 cursor-pointer py-2">
                  <input
                    type="checkbox"
                    checked={job.enabled}
                    onChange={(e) => updateLocal(job.id, { enabled: e.target.checked })}
                    className="accent-blue-500"
                  />
                  <span className="text-[#e6ebf2]">Job Enabled</span>
                </label>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[#1b2230] text-[11px] text-[#64748b]">
              <div className="font-mono-code">
                Last Run: {formatTimestamp(job.last_run_at, timezone)} ({job.last_status ?? 'Never'})
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleSave(job, false)}
                  className="tv-btn-secondary text-xs py-1.5 px-3 inline-flex items-center gap-1.5"
                >
                  <Save size={13} /> Save Config
                </button>
                <button
                  type="button"
                  onClick={() => void handleSave(job, true)}
                  className="tv-btn-primary text-xs py-1.5 px-3"
                >
                  Sync to Windows Task Scheduler
                </button>
              </div>
            </div>
          </div>
        ))}
      </div>
    </AppShell>
  );
};
