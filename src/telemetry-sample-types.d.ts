export interface ResourceObservation {
  timestamp: string;
  cpuPercent: number | null;
  memoryPercent: number | null;
  temperatureC: number | null;
  load1: number | null;
  networkRxBytesPerSecond: number | null;
  networkTxBytesPerSecond: number | null;
  diskReadBytesPerSecond: number | null;
  diskWriteBytesPerSecond: number | null;
}

export interface ResourceObservationPage {
  from: string;
  to: string;
  page: number;
  pageSize: number;
  total: number;
  revision: string;
  records: ResourceObservation[];
}
