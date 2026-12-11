import React from 'react';
import { VaultProvider, useVault } from '@/state/VaultContext';
import { OnboardingPage } from '@/pages/OnboardingPage';
import { MasterPasswordSetupPage } from '@/pages/MasterPasswordSetupPage';
import { RecoveryKeyPage } from '@/pages/RecoveryKeyPage';
import { UnlockPage } from '@/pages/UnlockPage';
import { DashboardPage } from '@/pages/DashboardPage';
import { PlatformArchivePage } from '@/pages/PlatformArchivePage';
import { ContactsPage } from '@/pages/ContactsPage';
import { ConversationViewerPage } from '@/pages/ConversationViewerPage';
import { MediaLibraryPage } from '@/pages/MediaLibraryPage';
import { GlobalSearchPage } from '@/pages/GlobalSearchPage';
import { TimelinePage } from '@/pages/TimelinePage';
import { ImportCenterPage } from '@/pages/ImportCenterPage';
import { ScheduledJobsPage } from '@/pages/ScheduledJobsPage';
import { IntegrityCenterPage } from '@/pages/IntegrityCenterPage';
import { BackupManagerPage } from '@/pages/BackupManagerPage';
import { EvidenceReportPage } from '@/pages/EvidenceReportPage';
import { SecuritySettingsPage } from '@/pages/SecuritySettingsPage';
import { AuditLogPage } from '@/pages/AuditLogPage';

const VaultRouter: React.FC = () => {
  const { loading, page } = useVault();

  if (loading) {
    return (
      <div className="min-h-screen bg-[#0b0e13] flex items-center justify-center text-xs font-mono-code text-[#93a1b5]">
        Initializing TraceVault security context...
      </div>
    );
  }

  switch (page) {
    case 'onboarding':
      return <OnboardingPage />;
    case 'setup-password':
      return <MasterPasswordSetupPage />;
    case 'recovery-key':
      return <RecoveryKeyPage />;
    case 'unlock':
      return <UnlockPage />;
    case 'dashboard':
      return <DashboardPage />;
    case 'whatsapp':
      return <PlatformArchivePage platform="whatsapp" />;
    case 'instagram':
      return <PlatformArchivePage platform="instagram" />;
    case 'contacts':
      return <ContactsPage />;
    case 'conversation':
      return <ConversationViewerPage />;
    case 'media':
      return <MediaLibraryPage />;
    case 'search':
      return <GlobalSearchPage />;
    case 'timeline':
      return <TimelinePage />;
    case 'import':
      return <ImportCenterPage />;
    case 'scheduler':
      return <ScheduledJobsPage />;
    case 'integrity':
      return <IntegrityCenterPage />;
    case 'backups':
      return <BackupManagerPage />;
    case 'reports':
      return <EvidenceReportPage />;
    case 'security':
      return <SecuritySettingsPage />;
    case 'audit':
      return <AuditLogPage />;
    default:
      return <DashboardPage />;
  }
};

export const App: React.FC = () => (
  <VaultProvider>
    <VaultRouter />
  </VaultProvider>
);

export default App;
