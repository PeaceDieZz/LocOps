export type DistributionMode =
  | 'installed_nsis'
  | 'installed_custom'
  | 'installed_deb'
  | 'installed_app_image'
  | 'portable'
  | 'dev_build'
  | 'unknown';

export type UpdaterStateKind =
  'not_configured' | 'idle' | 'update_available' | 'up_to_date' | 'unsupported_distribution';

export interface AvailableUpdateInfo {
  version: string;
  currentVersion: string;
  pubDate: string | null;
  notes: string | null;
  target: string;
}

export interface UpdaterStatusInfo {
  currentVersion: string;
  distributionMode: DistributionMode;
  inPlaceSupported: boolean;
  configured: boolean;
  endpointDisplay: string | null;
  checkOnStartup: boolean;
  lastCheckedAt: string | null;
  state: UpdaterStateKind;
  pendingUpdate: AvailableUpdateInfo | null;
}

export interface UpdateDownloadProgress {
  event: 'started' | 'progress' | 'finished';
  downloadedBytes: number;
  totalBytes: number | null;
}
