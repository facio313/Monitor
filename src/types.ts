export type TimeRange = '1h' | '24h' | '7d' | '30d';
export type MonitorDetailPage =
  | 'coverage'
  | 'resources'
  | 'network'
  | 'storage'
  | 'containers'
  | 'reliability'
  | 'maintenance'
  | 'infrastructure'
  | 'power'
  | 'incidents'
  | 'logs';
// `details` remains a compatibility-only route token for the legacy dashboard
// component and old deep links. New navigation resolves it to `resources`.
export type MonitorPage = 'overview' | 'details' | MonitorDetailPage;
export type MonitorLocale = 'ko' | 'en';

export type AgentHeartbeatStatus =
  | 'healthy'
  | 'delayed'
  | 'disconnected'
  | 'maintenance'
  | 'inactive'
  | 'unknown'
  | 'collection_error';

export interface AgentHeartbeatSummary {
  hostId: string | null;
  agentId: string | null;
  installationEpoch: string | null;
  identityGeneration: number | null;
  machineIdentityStatus: 'bound' | 'unavailable' | null;
  bootId: string | null;
  sequence: number | null;
  observedAt: string | null;
  receivedAt: string | null;
  expectedIntervalSeconds: number | null;
  lifecycle: 'active' | 'maintenance' | 'inactive' | null;
  transport: 'local-file' | null;
  status: AgentHeartbeatStatus;
  ageSeconds: number | null;
  clockSkewSeconds: number | null;
}

export interface TelemetrySample {
  timestamp: string | null;
  cpuPercent: number | null;
  memoryPercent: number | null;
  memoryUsedBytes: number | null;
  memoryTotalBytes: number | null;
  swapTotalBytes: number | null;
  swapUsedBytes: number | null;
  swapPercent: number | null;
  temperatureC: number | null;
  load1: number | null;
  load5: number | null;
  load15: number | null;
  cpuPressureSomeAvg10: number | null;
  cpuPressureFullAvg10: number | null;
  memoryPressureSomeAvg10: number | null;
  memoryPressureFullAvg10: number | null;
  ioPressureSomeAvg10: number | null;
  ioPressureFullAvg10: number | null;
  powerState: string | null;
  supplyVoltageVolts: number | null;
  throttledFlags: number | null;
  gpuMemoryBytes: number | null;
  gpuClockHz: number | null;
  networkRxBytesPerSecond: number | null;
  networkTxBytesPerSecond: number | null;
  networkRxErrorsPerSecond: number | null;
  networkTxErrorsPerSecond: number | null;
  networkRxDroppedPerSecond: number | null;
  networkTxDroppedPerSecond: number | null;
  diskReadBytesPerSecond: number | null;
  diskWriteBytesPerSecond: number | null;
}

export type LinuxCollectionStatus =
  | 'supported'
  | 'partial'
  | 'unsupported'
  | 'permission_error'
  | 'unavailable'
  | 'invalid'
  | 'collection_error';

export type LinuxRateStatus =
  | 'ok'
  | 'warmup'
  | 'counter_reset'
  | LinuxCollectionStatus;

export interface LinuxCapacityEvidence {
  status: LinuxCollectionStatus;
  current: number | null;
  maximum: number | null;
  usedPercent: number | null;
}

export interface LinuxDiagnostics {
  schemaVersion: 1 | null;
  collectedAt: string | null;
  status: LinuxCollectionStatus;
  resources: {
    status: LinuxCollectionStatus;
    processCount: number | null;
    processCountIsLowerBound: boolean;
    observedProcessCount: number | null;
    zombieCount: number | null;
    threadCount: number | null;
    scanTruncated: boolean;
    deadlineReached: boolean;
    pid: LinuxCapacityEvidence;
    systemFileDescriptors: LinuxCapacityEvidence;
    cgroupPids: LinuxCapacityEvidence & { version: 1 | 2 | null };
  };
  storage: {
    status: LinuxCollectionStatus;
    truncated: boolean;
    devices: Array<{
      name: string;
      type: string;
      rotational: boolean | null;
      rateStatus: LinuxRateStatus;
      queueDepth: number | null;
      readLatencyMilliseconds: number | null;
      writeLatencyMilliseconds: number | null;
      averageLatencyMilliseconds: number | null;
      utilizationPercent: number | null;
      averageQueueDepth: number | null;
      smartStatus: LinuxCollectionStatus;
      raidStatus: LinuxCollectionStatus;
      raidDegradedDevices: number | null;
      raidArrayState: string | null;
    }>;
  };
  network: {
    status: LinuxCollectionStatus;
    tcp: {
      status: LinuxCollectionStatus;
      rateStatus: LinuxRateStatus;
      outgoingSegmentsPerSecond: number | null;
      retransmittedSegmentsPerSecond: number | null;
      retransmissionPercent: number | null;
      assessment?: {
        status: 'ok' | 'insufficient_samples' | 'stale';
        observedAt: string | null;
        retransmissionPercent: number | null;
        sampleCount: number;
        windowSeconds: number;
        outboundSegmentsDelta: number;
        retransmittedSegmentsDelta: number;
      } | null;
      states: {
        established: number;
        synSent: number;
        synRecv: number;
        finWait1: number;
        finWait2: number;
        timeWait: number;
        close: number;
        closeWait: number;
        lastAck: number;
        listen: number;
        closing: number;
        newSynRecv: number;
      };
      socketScanStatus: LinuxCollectionStatus;
      socketScanTruncated: boolean;
      ephemeralPorts: LinuxCapacityEvidence & {
        rangeStart: number | null;
        rangeEnd: number | null;
      };
      conntrack: LinuxCapacityEvidence;
    };
  };
  reliability: {
    status: LinuxCollectionStatus;
    clock: {
      status: LinuxCollectionStatus;
      uptimeSeconds: number | null;
      bootTime: string | null;
      rebootDetectedSincePreviousSample: boolean | null;
      unexpectedReboot: boolean | null;
      unexpectedRebootStatus: string;
      timeSync: {
        status: LinuxCollectionStatus;
        reason: string | null;
        synchronized: boolean | null;
        ntpEnabled: boolean | null;
        ntpSupported: boolean | null;
        clockDriftMilliseconds: number | null;
        clockDriftStatus: LinuxCollectionStatus;
      };
    };
    systemd: {
      status: LinuxCollectionStatus;
      reason: string | null;
      truncated: boolean;
      units: Array<{
        unit: string;
        loadState: string;
        activeState: string;
        subState: string;
        restartCount: number | null;
        restartCountStatus: 'systemd_manager' | 'observed_invocation_changes';
        result: string;
        execMainStatus: number | null;
        invocationStatus: LinuxCollectionStatus | null;
      }>;
    };
  };
  power: {
    status: LinuxCollectionStatus;
    truncated: boolean;
    maximumTemperatureCelsius: number | null;
    sensors: Array<{
      source: 'thermal-zone' | 'hwmon';
      name: string;
      status: LinuxCollectionStatus;
      temperatureCelsius: number | null;
    }>;
    fans: Array<{
      name: string;
      status: LinuxCollectionStatus;
      rpm: number | null;
    }>;
    raspberryPi: {
      status: LinuxCollectionStatus;
      detected: boolean;
      temperatureCelsius: number | null;
      supplyVoltageVolts: number | null;
      throttledFlags: number | null;
      currentUnderVoltage: boolean | null;
      currentFrequencyCapped: boolean | null;
      currentThrottled: boolean | null;
      currentSoftTemperatureLimit: boolean | null;
      underVoltageOccurred: boolean | null;
      frequencyCapOccurred: boolean | null;
      throttlingOccurred: boolean | null;
      softTemperatureLimitOccurred: boolean | null;
      flagSource: 'vcgencmd' | 'hwmon-current-only' | null;
    };
  };
}

export interface DashboardPayload {
  generatedAt: string;
  range: TimeRange;
  stale: boolean;
  staleAfterMs?: number;
  latestObservedAt: string | null;
  agent: AgentHeartbeatSummary;
  host: {
    hostname: string | null;
    os: string | null;
    architecture: string | null;
    logicalCpuCount: number | null;
    uptimeSeconds: number | null;
  };
  reliability: ReliabilitySummary;
  linux: LinuxDiagnostics;
  latest: TelemetrySample | null;
  series: TelemetrySample[];
  telemetrySummary: TelemetrySummary;
  incidents: PeakIncident[];
  disksObservedAt?: string | null;
  disks: DiskUsage[];
  containerCollection: {
    status: 'fresh' | 'last-known' | 'unavailable' | 'permission-denied';
    observedAt: string | null;
  };
  dockerEventCollection?: DockerEventCollection;
  dockerEvents?: DockerContainerEvent[];
  syntheticProbeCollection?: SyntheticProbeCollection;
  syntheticProbes?: SyntheticProbeResult[];
  containers: ContainerStatus[];
  currentTraffic: IncidentTraffic[];
  alerts: AlertEvent[];
  ruleEvaluation: RuleEvaluation;
  ruleAlerts: RuleAlertCollection;
  privilegeEvents: PrivilegeEvent[];
  powerEvents: PowerEvent[];
  reliabilityEvents: ReliabilityEvent[];
  powerSummary: PowerSummary;
  system: SystemStatus;
}

export type RemoteAgentLifecycle = 'active' | 'maintenance' | 'inactive';
export type RemoteAgentStatus =
  | 'healthy'
  | 'delayed'
  | 'disconnected'
  | 'maintenance'
  | 'inactive'
  | 'revoked';

export interface RemoteAgentInventory {
  agentVersion: string;
  hostname: string;
  ipAddresses: string[];
  operatingSystem: string;
  ubuntuVersion: string | null;
  kernelVersion: string;
  architecture: string;
  cpuModel: string;
  memoryBytes: number;
}

export interface RemoteAgentSummary {
  registered: true;
  duplicate: boolean;
  agentId: string;
  hostId: string;
  installationEpoch: string;
  registeredAt: string;
  lastSeenAt: string;
  lastObservedAt: string;
  lifecycle: RemoteAgentLifecycle;
  status: RemoteAgentStatus;
  expectedHeartbeatIntervalSeconds: number;
  maxSequence: number;
  inventory: RemoteAgentInventory;
  certificate: {
    expiresAt: string;
    renewalRequired: boolean;
  };
  clockRejections: {
    count: number;
    lastRejectedAt: string | null;
  };
  revokedAt: string | null;
  revokedReason: 'compromised' | 'decommissioned' | 'operator' | 'reinstalled' | null;
  serverTime: string;
}

export interface RemoteAgentInventoryResponse {
  serverTime: string;
  transport: {
    tlsTermination: 'trusted-reverse-proxy';
    applicationVerifies: string[];
  };
  queue: {
    entries: number;
    bytes: number;
    priorityEntries: number;
    priorityBytes: number;
    normalEntries: number;
    normalBytes: number;
    maxEntries: number;
    maxBytes: number;
    maxBatchReceipts: number;
    maxQueueEntriesPerAgent: number;
    maxQueueBytesPerAgent: number;
    maxBatchReceiptsPerAgent: number;
    maxIdempotencyRecordsPerAgent: number;
    priorityReservePercent: number;
    rejectedBatches: number;
    rejectedRecords: number;
    duplicateBatches: number;
    duplicateRecords: number;
    outOfOrderRecords: number;
    expiredQueueBatches: number;
  };
  agents: RemoteAgentSummary[];
}

export interface TelemetrySummary {
  sampleCount: number;
  validSamples?: Record<'cpuPercent' | 'memoryPercent' | 'temperatureC' | 'load1', number>;
  cpuAveragePercent: number | null;
  cpuPeakPercent: number | null;
  memoryAveragePercent: number | null;
  memoryPeakPercent: number | null;
  temperatureAverageC: number | null;
  temperaturePeakC: number | null;
  load1Average: number | null;
  load1Peak: number | null;
  networkReceivedBytes: number;
  networkTransmittedBytes: number;
  diskReadBytes: number;
  diskWrittenBytes: number;
  longestInterval?: { from: string; to: string; durationMs: number } | null;
  rateIntervals?: Record<'networkReceivedBytes' | 'networkTransmittedBytes' | 'diskReadBytes' | 'diskWrittenBytes', number>;
}

export interface ReliabilitySummary {
  bootStartedAt: string | null;
  collectorGapSeconds: number | null;
  sshListenersAvailable: boolean | null;
  networkLinkAvailable: boolean | null;
  nvmeMitigationActive: boolean | null;
}

export type ReliabilityEventKind =
  | 'host-boot'
  | 'collector-gap'
  | 'ssh-listener'
  | 'network-link'
  | 'nvme-reset'
  | 'nvme-io'
  | 'pcie-aer'
  | 'pcie-link'
  | 'rcu-stall'
  | 'kernel-warning'
  | 'kernel-oops'
  | 'kernel-panic'
  | 'hung-task'
  | 'oom-kill'
  | 'filesystem-error'
  | 'nvme-mitigation';

export interface ReliabilityEvent {
  timestamp: string;
  severity: 'info' | 'warning' | 'critical';
  kind: ReliabilityEventKind;
  status: string;
  message: string;
  durationSeconds: number | null;
}

export type RuleEvaluationPhase =
  | 'inactive'
  | 'pending'
  | 'firing'
  | 'recovering'
  | 'no_data'
  | 'unsupported'
  | 'permission_denied'
  | 'collection_error';

export type RuleObservationStatus =
  | 'ok'
  | 'no_data'
  | 'stale'
  | 'collection_error'
  | 'permission_denied'
  | 'unsupported';

export type RuleSeverity = 'info' | 'warning' | 'critical';

export interface RuleEvaluationState {
  ruleId: string;
  target: string;
  metric: string;
  severity: RuleSeverity;
  description: string;
  runbook: string;
  phase: RuleEvaluationPhase;
  breachSamples: number;
  recoverySamples: number;
  missingSamples: number;
  openedAt: string | null;
  conditionStartedAt: string | null;
  recoveryStartedAt: string | null;
  missingStartedAt: string | null;
  evaluationIntervalSeconds: number;
  changedAt: string;
  lastEvaluatedAt: string;
  lastValue: number | null;
  observationStatus: RuleObservationStatus;
}

export interface RuleAlertEvent {
  schemaVersion: 1;
  rulePackVersion: string;
  idempotencyKey: string;
  ruleId: string;
  target: string;
  transition: 'firing' | 'resolved';
  severity: RuleSeverity;
  notificationState: 'ready' | 'suppressed' | 'silenced';
  observedAt: string;
  openedAt: string;
  value: number | null;
  status: RuleObservationStatus;
  labels: Record<string, string>;
  description: string;
  runbook: string;
}

export interface RuleEvaluation {
  schemaVersion: 1;
  status: 'ok' | 'last-known' | 'collection_error' | 'unavailable';
  rulePackVersion: string | null;
  evaluatedAt: string | null;
  summary: Partial<Record<RuleEvaluationPhase, number>>;
  states: Record<string, RuleEvaluationState>;
}

export interface RuleAlertCollection {
  status: 'ok' | 'collection_error' | 'unavailable';
  events: RuleAlertEvent[];
}

export interface SystemEventCount {
  count: number;
  lastEventAt: string | null;
}

export interface SystemVersions {
  kernelRunning: string | null;
  kernelLatestInstalled: string | null;
  kernelRebootRequired: boolean | null;
  bootloaderCurrent: string | null;
  bootloaderLatest: string | null;
  bootloaderChannel: string | null;
  nvmeModel: string | null;
  nvmeFirmware: string | null;
  collector: string | null;
}

export interface SystemPcieStatus {
  configuredGeneration: number | null;
  negotiatedGeneration: number | null;
  negotiatedSpeedGtps: number | null;
  negotiatedWidth: number | null;
  endpointMaxGeneration: number | null;
  endpointMaxWidth: number | null;
  aspmDisabled: boolean | null;
  nvmePowerSavingDisabled: boolean | null;
  aerCorrectableCount: number | null;
  aerNonFatalCount: number | null;
  aerFatalCount: number | null;
  correctableStatusActive: boolean | null;
  nonFatalStatusActive: boolean | null;
  fatalStatusActive: boolean | null;
}

export interface SystemKernelStatus {
  warning: SystemEventCount;
  oops: SystemEventCount;
  panic: SystemEventCount;
  hungTask: SystemEventCount;
  rcuStall: SystemEventCount;
  rcuExpedited: SystemEventCount;
  oomKill: SystemEventCount;
  filesystemError: SystemEventCount;
  nvmeReset: SystemEventCount;
  nvmeIo: SystemEventCount;
  pcieAerCorrectable: SystemEventCount;
  pcieAerNonFatal: SystemEventCount;
  pcieAerFatal: SystemEventCount;
}

export interface SystemRebootStatus {
  status: 'ok' | 'unavailable' | 'permission-denied' | 'collection-error';
  required: boolean | null;
  observedAt: string | null;
  packages: string[];
  packagesStatus: 'ok' | 'unavailable' | 'permission-denied' | 'collection-error';
  packagesTruncated: boolean;
}

export interface SystemStatus {
  /** Optional only for compatibility with snapshots from older collectors. */
  reboot?: SystemRebootStatus;
  versions: SystemVersions;
  pcie: SystemPcieStatus;
  kernel: SystemKernelStatus;
}

export type IncidentPhase = 'active' | 'follow-up' | 'recovered';
export type IncidentReason = 'cpu' | 'memory' | 'temperature' | 'load' | 'disk-io' | 'power-throttle' | 'traffic';

export interface IncidentPressureMetric {
  someAvg10: number | null;
  fullAvg10: number | null;
}

export interface IncidentProcess {
  name: string;
  instances: number;
  cpuPercent: number | null;
  memoryBytes: number | null;
}

export interface IncidentTraffic {
  app: string;
  requestCount: number;
  status2xx: number;
  status3xx: number;
  status4xx: number;
  status5xx: number;
  slowCount: number;
  avgResponseMs: number | null;
  maxResponseMs: number | null;
}

export interface PeakIncident {
  id: string;
  startedAt: string;
  observedAt: string;
  endedAt: string | null;
  phase: IncidentPhase;
  reasons: IncidentReason[];
  metrics: TelemetrySample;
  pressure: {
    cpu: IncidentPressureMetric;
    memory: IncidentPressureMetric;
    io: IncidentPressureMetric;
  };
  processes: IncidentProcess[];
  containers: ContainerStatus[];
  traffic: IncidentTraffic[];
  peaks: {
    cpuPercent: number | null;
    memoryPercent: number | null;
    temperatureC: number | null;
    load1: number | null;
  } | null;
  durationSeconds: number | null;
}

export interface PowerEvent {
  timestamp: string;
  severity: string;
  kind: string | null;
  status: string | null;
  message: string;
  supplyVoltageVolts: number | null;
  throttledFlags: number | null;
}

export interface PowerSummary {
  sampleCount: number;
  voltageSampleCount: number;
  minSupplyVoltageVolts: number | null;
  averageSupplyVoltageVolts: number | null;
  maxSupplyVoltageVolts: number | null;
  underVoltageSampleCount: number;
  throttledSampleCount: number;
}

export interface DiskUsage {
  mount: string;
  totalBytes: number | null;
  usedBytes: number | null;
  availableBytes: number | null;
  usedPercent: number | null;
  inodeUsedPercent: number | null;
  readOnly: boolean | null;
}

export interface ContainerStatus {
  name: string;
  project?: string | null;
  owner: string | null;
  state: string | null;
  health: string | null;
  healthcheckConfigured?: boolean | null;
  cpuPercent: number | null;
  memoryBytes: number | null;
  memoryPercent: number | null;
  memoryLimitBytes?: number | null;
  memoryInactiveFileBytes?: number | null;
  memoryWorkingSetBytes?: number | null;
  cpuLimitCores?: number | null;
  pidLimit?: number | null;
  restartCount?: number | null;
  restartCountDelta?: number | null;
  oomKilled?: boolean | null;
  startedAt?: string | null;
  finishedAt?: string | null;
  instanceId?: string | null;
  pidCount?: number | null;
  cpuThrottledPercent?: number | null;
  cpuThrottledPeriods?: number | null;
  cpuThrottledSeconds?: number | null;
  blockReadBytes?: number | null;
  blockWriteBytes?: number | null;
  blockReadBytesPerSecond?: number | null;
  blockWriteBytesPerSecond?: number | null;
  networkRxBytes?: number | null;
  networkTxBytes?: number | null;
  networkRxBytesPerSecond?: number | null;
  networkTxBytesPerSecond?: number | null;
  networkErrors?: number | null;
  networkErrorsPerSecond?: number | null;
  writableLayerBytes?: number | null;
  volumeCount?: number | null;
  bindMountCount?: number | null;
  tmpfsMountCount?: number | null;
  networkAttachmentCount?: number | null;
  publishedPortCount?: number | null;
  privileged?: boolean | null;
  hostPid?: boolean | null;
  hostIpc?: boolean | null;
  hostNetwork?: boolean | null;
  dockerSocketMounted?: boolean | null;
  sensitiveBindMounted?: boolean | null;
  writableSensitiveBindMounted?: boolean | null;
  mountPolicyStatus?: 'approved' | 'drift' | 'unknown' | 'unmanaged';
  rootUser?: boolean | null;
  readOnlyRootFilesystem?: boolean | null;
  addedCapabilityCount?: number | null;
  dangerousCapabilityCount?: number | null;
  excessiveCapabilities?: boolean | null;
  imageName?: string | null;
  imageTag?: string | null;
  imageDigest?: string | null;
  imageDigestSource?: 'repo-digest' | 'local-image-id' | null;
  usesLatestTag?: boolean | null;
  imageDigestDrift?: boolean | null;
  imageDigestChanged?: boolean | null;
}

export interface DockerEventCollection {
  status: 'fresh' | 'gap' | 'unavailable' | 'permission-denied';
  observedAt: string | null;
  cursorAt: string | null;
  reconnectCount: number;
  gapCount: number;
  gapDetected: boolean;
  logCollectionStatus: 'unsupported';
}

export interface DockerContainerEvent {
  id: string;
  occurredAt: string;
  action: 'create' | 'start' | 'stop' | 'die' | 'kill' | 'pause' | 'unpause' | 'restart' | 'oom' | 'health_status' | 'destroy';
  containerName: string;
  project: string;
  instanceId: string;
  exitCode: number | null;
  healthStatus: 'healthy' | 'unhealthy' | 'starting' | null;
}

export interface SyntheticProbeCollection {
  status: 'fresh' | 'stale' | 'unsupported' | 'permission-denied' | 'unavailable' | 'collection-error';
  observedAt: string | null;
}

export interface SyntheticProbeResult {
  id: string;
  status: 'ok' | 'dns' | 'permission' | 'timeout' | 'tls' | 'http' | 'invalid' | 'unsupported';
  checkedAt: string;
  httpStatus: number | null;
  redirectCount: number;
  latencyMilliseconds: number;
  certificateExpiresAt: string | null;
  certificateDaysRemaining: number | null;
}

export interface AlertEvent {
  timestamp: string;
  severity: string;
  kind: string | null;
  status: string | null;
  message: string;
}

export interface PrivilegeEvent {
  timestamp: string;
  actor: string | null;
  target: string | null;
  action: string;
  result: string;
}

export type InfrastructureLedgerCategory =
  | 'network'
  | 'security'
  | 'identity-access'
  | 'dns-edge'
  | 'reliability'
  | 'compute-kernel'
  | 'storage-filesystem'
  | 'backup-recovery'
  | 'observability-logging'
  | 'service-deployment'
  | 'containers'
  | 'packages-firmware'
  | 'governance-documentation'
  | 'hardware-physical';

export type InfrastructureLedgerStatus =
  | 'completed'
  | 'in-progress'
  | 'pending'
  | 'deferred'
  | 'recommended'
  | 'observed'
  | 'superseded'
  | 'not-applicable';

export type InfrastructureLedgerWorkType =
  | 'change'
  | 'configuration'
  | 'audit'
  | 'hardening'
  | 'mitigation'
  | 'update'
  | 'verification'
  | 'incident'
  | 'maintenance'
  | 'recommendation'
  | 'decision'
  | 'documentation';

export type InfrastructureLedgerPriority = 'critical' | 'high' | 'medium' | 'low' | 'informational';
export type InfrastructureLedgerConfidence = 'current-state' | 'documented' | 'inferred' | 'recommendation';
export type InfrastructureLedgerVerification = 'verified' | 'partially-verified' | 'unverified' | 'not-applicable';
export type InfrastructureLedgerApplicability = 'applicable' | 'needs-assessment' | 'not-applicable';
export type InfrastructureLedgerImpact = 'none' | 'observed-none' | 'low' | 'brief' | 'maintenance-window-required' | 'unknown';
export type InfrastructureLedgerSensitivity = 'public' | 'internal' | 'restricted';
export type InfrastructureLedgerCsfFunction = 'govern' | 'identify' | 'protect' | 'detect' | 'respond' | 'recover';

export interface InfrastructureLedgerText {
  ko: string;
  en: string;
}

export interface InfrastructureLedgerEvidence {
  kind: 'runtime' | 'file' | 'journal' | 'package-log' | 'repository' | 'session' | 'standard' | 'operator';
  reference: string;
  observedAt: string;
  note: InfrastructureLedgerText;
}

export interface InfrastructureLedgerEntry {
  id: string;
  itemKey: string;
  revision: number;
  occurredAt: string;
  recordedAt: string;
  category: InfrastructureLedgerCategory;
  workType: InfrastructureLedgerWorkType;
  status: InfrastructureLedgerStatus;
  priority: InfrastructureLedgerPriority;
  confidence: InfrastructureLedgerConfidence;
  verification: InfrastructureLedgerVerification;
  applicability: InfrastructureLedgerApplicability;
  impact: InfrastructureLedgerImpact;
  sensitivity: InfrastructureLedgerSensitivity;
  csfFunctions: InfrastructureLedgerCsfFunction[];
  title: InfrastructureLedgerText;
  summary: InfrastructureLedgerText;
  rationale: InfrastructureLedgerText;
  details: InfrastructureLedgerText;
  outcome: InfrastructureLedgerText;
  nextAction: InfrastructureLedgerText;
  actor: string;
  scope: string[];
  evidence: InfrastructureLedgerEvidence[];
  referenceIds: string[];
  relatedIds: string[];
  supersedes: string | null;
  dueAt: string | null;
  recurrence: InfrastructureLedgerText | null;
}

export interface InfrastructureLedgerReference {
  id: string;
  title: string;
  publisher: string;
  url: string;
  publishedAt: string | null;
  accessedAt: string;
}

export interface InfrastructureLedgerResponse {
  schemaVersion: 1;
  generatedAt: string;
  updatedAt: string;
  limits: {
    usedBytes: number;
    maximumBytes: number;
    maximumEntries: number;
    maximumReferences: number;
  };
  coverage: {
    from: string | null;
    through: string;
    sources: Array<{
      id: string;
      label: InfrastructureLedgerText;
      from: string | null;
      through: string | null;
    }>;
    limitations: InfrastructureLedgerText[];
  };
  references: InfrastructureLedgerReference[];
  entries: InfrastructureLedgerEntry[];
}
