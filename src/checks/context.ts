import type { HttpClient, HttpResult } from '../scanner/request.js';
import type {
  CheckItem,
  Finding,
  FindingCategory,
  ScanMode,
  ScanOptions,
  WebsecConfig,
} from '../types/scanner.js';

export interface CheckContext {
  target: URL;
  mode: ScanMode;
  options: ScanOptions;
  config: WebsecConfig;
  http: HttpClient;
  initial: HttpResult;
  httpsProbe: HttpResult | null;
  isLocal: boolean;
}

export interface CheckResultShape {
  id: string;
  title: string;
  category: FindingCategory;
  items: CheckItem[];
  findings: Finding[];
  durationMs: number;
}

export type Check = (ctx: CheckContext) => Promise<CheckResultShape>;
