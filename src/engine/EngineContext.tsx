import React, { createContext, useContext, useEffect, useState, ReactNode, useCallback } from 'react';
import { Platform, NativeModules } from 'react-native';

// ============================================================================
// Types matching Rust engine
// ============================================================================

export interface EngineConfig {
  name: string;
  version: string;
  maxWorkers: number;
  virusTotalApiKey?: string;
  apiBaseUrl?: string;
  timeoutSeconds?: number;
  maxFileSizeMb?: number;
}

export type ComputeRequest =
  | { operation: 'scan_file'; filePath: string; apiKey?: string }
  | { operation: 'scan_url'; url: string; apiKey?: string }
  | { operation: 'scan_installed_apps'; apiKey?: string; packageNames?: string[] }
  | { operation: 'get_report'; hash: string; apiKey?: string }
  | { operation: 'get_url_report'; urlId: string; apiKey?: string }
  | { operation: 'analyze_risk'; report: any }
  | { operation: 'detect_variants'; report: any }
  | { operation: 'set_api_key'; apiKey: string }
  | { operation: 'clear_api_key' }
  | { operation: 'echo'; message: string };

export interface EngineResult {
  success: boolean;
  message?: string;
  data?: any;
  error?: { code: string; message: string };
  progress?: { phase: string; message: string; percent?: number };
}

export interface EngineInfo {
  name?: string;
  version?: string;
  maxWorkers?: number;
  status: string;
  apiKeyConfigured?: boolean;
}

export interface ScanProgress {
  phase: string;
  message: string;
  percent?: number;
  currentFile?: string;
  filesScanned?: number;
  totalFiles?: number;
}

export interface ScanResult {
  filePath: string;
  fileHash: string;
  fileName: string;
  fileSize: number;
  fileType: string;
  verdict: string;
  riskScore: RiskScore;
  variantAnalysis: VariantAnalysis;
  report?: any;
  timestamp: string;
}

export interface RiskScore {
  overall: number;
  detectionRatio: number;
  confidence: number;
  verdict: string;
  factors: RiskFactor[];
  breakdown: RiskBreakdown;
}

export interface RiskFactor {
  category: string;
  weight: number;
  value: number;
  contribution: number;
  description: string;
}

export interface RiskBreakdown {
  engineDetection: number;
  threatClassification: number;
  sandboxBehavior: number;
  yaraMatches: number;
  sigmaMatches: number;
  communityVotes: number;
  reputation: number;
  androidPermissions: number;
  certificateTrust: number;
  codeObfuscation: number;
  networkIndicators: number;
  fileAnomalies: number;
}

export interface VariantAnalysis {
  family: string;
  variant: string;
  confidence: number;
  lineage: VariantNode[];
  similarSamples: SimilarSample[];
  yaraRules: string[];
  behaviorPatterns: string[];
  threatNames: string[];
  firstSeen?: string;
  lastSeen?: string;
}

export interface VariantNode {
  sha256: string;
  firstSeen: string;
  threatName: string;
  variantLabel: string;
  detectionCount: number;
}

export interface SimilarSample {
  sha256: string;
  similarity: number;
  sharedYara: string[];
  sharedBehavior: string[];
  commonThreatNames: string[];
  firstSubmission?: string;
}

export interface InstalledApp {
  packageName: string;
  appName: string;
  versionName: string;
  versionCode: number;
  apkPath: string;
  size: number;
  flags: number;
  installerPackageName?: string;
}

// ============================================================================
// Native Module Interface
// ============================================================================

interface NativeMtseaxEngine {
  initialize(config: string): Promise<boolean>;
  compute(request: string): Promise<string>;
  getInfo(): Promise<string>;
  shutdown(): Promise<boolean>;
  freeString(ptr: number): void;
}

const nativeModule = Platform.OS === 'android' || Platform.OS === 'ios'
  ? (NativeModules.MtseaxEngine as NativeMtseaxEngine | undefined)
  : undefined;

const isWeb = Platform.OS === 'web';

// ============================================================================
// Engine Context
// ============================================================================

interface EngineContextType {
  initialized: boolean;
  initializing: boolean;
  info: EngineInfo | null;
  initialize: (config: EngineConfig) => Promise<boolean>;
  compute: (request: ComputeRequest) => Promise<EngineResult>;
  getInfo: () => Promise<EngineInfo>;
  shutdown: () => Promise<boolean>;
  // High-level operations
  scanFile: (filePath: string, apiKey?: string, onProgress?: (progress: ScanProgress) => void) => Promise<ScanResult>;
  scanUrl: (url: string, apiKey?: string, onProgress?: (progress: ScanProgress) => void) => Promise<ScanResult>;
  getReport: (hash: string, apiKey?: string) => Promise<any>;
  getUrlReport: (urlId: string, apiKey?: string) => Promise<any>;
  analyzeRisk: (report: any) => Promise<RiskScore>;
  detectVariants: (report: any) => Promise<VariantAnalysis>;
  setApiKey: (apiKey: string) => Promise<boolean>;
  clearApiKey: () => Promise<boolean>;
  getInstalledApps: () => Promise<InstalledApp[]>;
  scanInstalledApps: (apps: InstalledApp[], apiKey?: string, onProgress?: (progress: ScanProgress) => void) => Promise<ScanResult[]>;
}

const EngineContext = createContext<EngineContextType | null>(null);

export const EngineProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [initialized, setInitialized] = useState(false);
  const [initializing, setInitializing] = useState(false);
  const [info, setInfo] = useState<EngineInfo | null>(null);

  const initialize = useCallback(async (config: EngineConfig): Promise<boolean> => {
    if (initialized) return true;
    setInitializing(true);

    try {
      let result = false;
      
      if (isWeb || !nativeModule) {
        await new Promise(resolve => setTimeout(resolve, 100));
        result = true;
      } else {
        result = await nativeModule.initialize(JSON.stringify(config));
      }

      if (result) {
        setInitialized(true);
        const engineInfo = await getInfo();
        setInfo(engineInfo);
      }
      
      setInitializing(false);
      return result;
    } catch (error) {
      console.error('Engine initialize error:', error);
      setInitializing(false);
      return false;
    }
  }, [initialized]);

  const compute = useCallback(async (request: ComputeRequest): Promise<EngineResult> => {
    if (!initialized) {
      return { success: false, message: 'Engine not initialized' };
    }

    try {
      if (isWeb || !nativeModule) {
        return mockCompute(request);
      }
      
      const resultJson = await nativeModule.compute(JSON.stringify(request));
      return JSON.parse(resultJson);
    } catch (error) {
      console.error('Engine compute error:', error);
      return { success: false, message: String(error) };
    }
  }, [initialized]);

  const getInfo = useCallback(async (): Promise<EngineInfo> => {
    try {
      if (isWeb || !nativeModule) {
        return { status: 'mock_initialized', name: 'MTSeaX Engine', version: '1.0.0', maxWorkers: 4, apiKeyConfigured: false };
      }
      
      const infoJson = await nativeModule.getInfo();
      return JSON.parse(infoJson);
    } catch (error) {
      console.error('Engine getInfo error:', error);
      return { status: 'error' };
    }
  }, []);

  const shutdown = useCallback(async (): Promise<boolean> => {
    if (!initialized) return true;

    try {
      let result = true;
      
      if (!isWeb && nativeModule) {
        result = await nativeModule.shutdown();
      }
      
      if (result) {
        setInitialized(false);
        setInfo(null);
      }
      return result;
    } catch (error) {
      console.error('Engine shutdown error:', error);
      return false;
    }
  }, [initialized]);

  // High-level operations
  const scanFile = useCallback(async (filePath: string, apiKey?: string, onProgress?: (progress: ScanProgress) => void): Promise<ScanResult> => {
    const request: ComputeRequest = { operation: 'scan_file', filePath, apiKey };
    const result = await compute(request);
    
    if (result.progress && onProgress) {
      onProgress(result.progress);
    }
    
    if (!result.success || !result.data) {
      throw new Error(result.message || result.error?.message || 'Scan failed');
    }
    
    return result.data;
  }, [compute]);

  const scanUrl = useCallback(async (url: string, apiKey?: string, onProgress?: (progress: ScanProgress) => void): Promise<ScanResult> => {
    const request: ComputeRequest = { operation: 'scan_url', url, apiKey };
    const result = await compute(request);
    
    if (result.progress && onProgress) {
      onProgress(result.progress);
    }
    
    if (!result.success || !result.data) {
      throw new Error(result.message || result.error?.message || 'URL scan failed');
    }
    
    return result.data;
  }, [compute]);

  const getReport = useCallback(async (hash: string, apiKey?: string) => {
    const request: ComputeRequest = { operation: 'get_report', hash, apiKey };
    const result = await compute(request);
    if (!result.success) throw new Error(result.message || 'Failed to get report');
    return result.data;
  }, [compute]);

  const getUrlReport = useCallback(async (urlId: string, apiKey?: string) => {
    const request: ComputeRequest = { operation: 'get_url_report', urlId, apiKey };
    const result = await compute(request);
    if (!result.success) throw new Error(result.message || 'Failed to get URL report');
    return result.data;
  }, [compute]);

  const analyzeRisk = useCallback(async (report: any) => {
    const request: ComputeRequest = { operation: 'analyze_risk', report };
    const result = await compute(request);
    if (!result.success) throw new Error(result.message || 'Risk analysis failed');
    return result.data;
  }, [compute]);

  const detectVariants = useCallback(async (report: any) => {
    const request: ComputeRequest = { operation: 'detect_variants', report };
    const result = await compute(request);
    if (!result.success) throw new Error(result.message || 'Variant detection failed');
    return result.data;
  }, [compute]);

  const setApiKey = useCallback(async (apiKey: string) => {
    const request: ComputeRequest = { operation: 'set_api_key', apiKey };
    const result = await compute(request);
    return result.success;
  }, [compute]);

  const clearApiKey = useCallback(async () => {
    const request: ComputeRequest = { operation: 'clear_api_key' };
    const result = await compute(request);
    return result.success;
  }, [compute]);

  const getInstalledApps = useCallback(async (): Promise<InstalledApp[]> => {
    const request: ComputeRequest = { operation: 'scan_installed_apps', packageNames: [] };
    const result = await compute(request);
    if (!result.success) throw new Error(result.message || 'Failed to get installed apps');
    return result.data || [];
  }, [compute]);

  const scanInstalledApps = useCallback(async (apps: InstalledApp[], apiKey?: string, onProgress?: (progress: ScanProgress) => void): Promise<ScanResult[]> => {
    const request: ComputeRequest = { operation: 'scan_installed_apps', apiKey, packageNames: apps.map(a => a.packageName) };
    const result = await compute(request);
    
    if (result.progress && onProgress) {
      onProgress(result.progress);
    }
    
    if (!result.success || !result.data) {
      throw new Error(result.message || result.error?.message || 'Batch scan failed');
    }
    
    return result.data;
  }, [compute]);

  useEffect(() => {
    initialize({ name: 'MTSeaX', version: '1.0.0', maxWorkers: 4 });
  }, [initialize]);

  return (
    <EngineContext.Provider value={{
      initialized,
      initializing,
      info,
      initialize,
      compute,
      getInfo,
      shutdown,
      scanFile,
      scanUrl,
      getReport,
      getUrlReport,
      analyzeRisk,
      detectVariants,
      setApiKey,
      clearApiKey,
      getInstalledApps,
      scanInstalledApps,
    }}>
      {children}
    </EngineContext.Provider>
  );
};

export const useEngine = (): EngineContextType => {
  const context = useContext(EngineContext);
  if (!context) {
    throw new Error('useEngine must be used within EngineProvider');
  }
  return context;
};

// Mock implementation for web/development
const mockCompute = (request: ComputeRequest): EngineResult => {
  const { operation } = request;
  
  switch (operation) {
    case 'scan_file': {
      return {
        success: true,
        message: 'Mock file scan completed',
        data: {
          filePath: (request as any).filePath,
          fileHash: 'mock_sha256_hash',
          fileName: 'sample.apk',
          fileSize: 1024000,
          fileType: 'APK',
          verdict: 'Harmless',
          riskScore: {
            overall: 15,
            detectionRatio: 0.02,
            confidence: 0.8,
            verdict: 'Harmless',
            factors: [
              { category: 'EngineDetection', weight: 0.3, value: 10, contribution: 3, description: '2/60 engines flagged' },
              { category: 'AndroidPermissions', weight: 0.08, value: 30, contribution: 2.4, description: '5/20 dangerous permissions' },
            ],
            breakdown: { engineDetection: 3, threatClassification: 0, sandboxBehavior: 0, yaraMatches: 0, sigmaMatches: 0, communityVotes: 0, reputation: 0, androidPermissions: 2, certificateTrust: 0, codeObfuscation: 0, networkIndicators: 0, fileAnomalies: 0 }
          },
          variantAnalysis: {
            family: 'Unknown',
            variant: 'Unknown',
            confidence: 0,
            lineage: [],
            similarSamples: [],
            yaraRules: [],
            behaviorPatterns: [],
            threatNames: [],
          },
          timestamp: new Date().toISOString(),
        }
      };
    }
    case 'scan_url': {
      return {
        success: true,
        message: 'Mock URL scan completed',
        data: {
          filePath: (request as any).url,
          fileHash: 'mock_url_id',
          fileName: (request as any).url,
          fileSize: 0,
          fileType: 'URL',
          verdict: 'Harmless',
          riskScore: {
            overall: 10,
            detectionRatio: 0.01,
            confidence: 0.7,
            verdict: 'Harmless',
            factors: [],
            breakdown: { engineDetection: 2, threatClassification: 0, sandboxBehavior: 0, yaraMatches: 0, sigmaMatches: 0, communityVotes: 0, reputation: 0, androidPermissions: 0, certificateTrust: 0, codeObfuscation: 0, networkIndicators: 0, fileAnomalies: 0 }
          },
          variantAnalysis: { family: 'Unknown', variant: 'Unknown', confidence: 0, lineage: [], similarSamples: [], yaraRules: [], behaviorPatterns: [], threatNames: [] },
          timestamp: new Date().toISOString(),
        }
      };
    }
    case 'analyze_risk': {
      return {
        success: true,
        message: 'Mock risk analysis completed',
        data: {
          overall: 25,
          detectionRatio: 0.05,
          confidence: 0.85,
          verdict: 'Suspicious',
          factors: [
            { category: 'EngineDetection', weight: 0.3, value: 40, contribution: 12, description: '4/60 engines malicious' },
            { category: 'ThreatClassification', weight: 0.15, value: 60, contribution: 9, description: 'Trojan.Generic' },
            { category: 'AndroidPermissions', weight: 0.08, value: 50, contribution: 4, description: '10/20 dangerous permissions' },
          ],
          breakdown: { engineDetection: 12, threatClassification: 9, sandboxBehavior: 0, yaraMatches: 0, sigmaMatches: 0, communityVotes: 0, reputation: 0, androidPermissions: 4, certificateTrust: 0, codeObfuscation: 0, networkIndicators: 0, fileAnomalies: 0 }
        }
      };
    }
    case 'detect_variants': {
      return {
        success: true,
        message: 'Mock variant detection completed',
        data: {
          family: 'Generic Trojan',
          variant: 'Trojan.Generic.123',
          confidence: 0.75,
          lineage: [
            { sha256: 'historical_1', firstSeen: '2023-01-01T00:00:00Z', threatName: 'Trojan.Generic.v1', variantLabel: 'v1', detectionCount: 15 },
            { sha256: 'historical_2', firstSeen: '2023-02-01T00:00:00Z', threatName: 'Trojan.Generic.v2', variantLabel: 'v2', detectionCount: 20 },
          ],
          similarSamples: [
            { sha256: 'similar_1', similarity: 0.85, sharedYara: ['rule1', 'rule2'], sharedBehavior: ['network_c2'], commonThreatNames: ['Trojan.Generic'], firstSubmission: '2023-03-01T00:00:00Z' },
          ],
          yaraRules: ['rule1', 'rule2'],
          behaviorPatterns: ['network_c2', 'file_drop'],
          threatNames: ['Trojan.Generic', 'Malware.Generic'],
          firstSeen: '2023-01-01T00:00:00Z',
          lastSeen: '2023-12-01T00:00:00Z',
        }
      };
    }
    case 'set_api_key': {
      return { success: true, message: 'API key set (mock)', data: { status: 'api_key_set' } };
    }
    case 'clear_api_key': {
      return { success: true, message: 'API key cleared (mock)', data: { status: 'api_key_cleared' } };
    }
    case 'scan_installed_apps': {
      return {
        success: true,
        message: 'Mock installed apps retrieved',
        data: [
          { packageName: 'com.example.app1', appName: 'Example App 1', versionName: '1.0', versionCode: 1, apkPath: '/data/app/com.example.app1.apk', size: 1024000, flags: 0, installerPackageName: 'com.android.vending' },
          { packageName: 'com.example.app2', appName: 'Example App 2', versionName: '2.0', versionCode: 2, apkPath: '/data/app/com.example.app2.apk', size: 2048000, flags: 0, installerPackageName: 'com.android.vending' },
        ]
      };
    }
    case 'echo': {
      return { success: true, message: 'Echo completed (mock)', data: { echo: (request as any).message || '' } };
    }
    default:
      return { success: false, message: `Unknown operation: ${operation}` };
  }
};
