import React, { createContext, useContext, useEffect, useState, ReactNode } from 'react';
import { Platform } from 'react-native';

export interface EngineConfig {
  name: string;
  version: string;
  maxWorkers: number;
}

export interface ComputeRequest {
  operation: string;
  params: Record<string, unknown>;
}

export interface EngineResult {
  success: boolean;
  message: string;
  data?: Record<string, unknown>;
}

export interface EngineInfo {
  name?: string;
  version?: string;
  maxWorkers?: number;
  status: string;
}

interface EngineContextType {
  initialized: boolean;
  initializing: boolean;
  info: EngineInfo | null;
  initialize: (config: EngineConfig) => Promise<boolean>;
  compute: (request: ComputeRequest) => Promise<EngineResult>;
  getInfo: () => Promise<EngineInfo>;
  shutdown: () => Promise<boolean>;
}

const EngineContext = createContext<EngineContextType | null>(null);

const loadNativeModule = (): any => {
  if (Platform.OS === 'android' || Platform.OS === 'ios') {
    try {
      const { NativeModules } = require('react-native');
      return NativeModules.MtseaxEngine;
    } catch {
      return null;
    }
  }
  return null;
};

const nativeModule = loadNativeModule();

const isWeb = Platform.OS === 'web';

export const EngineProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [initialized, setInitialized] = useState(false);
  const [initializing, setInitializing] = useState(false);
  const [info, setInfo] = useState<EngineInfo | null>(null);

  const initialize = async (config: EngineConfig): Promise<boolean> => {
    if (initialized) return true;
    setInitializing(true);

    try {
      let result = false;
      
      if (isWeb || !nativeModule) {
        await new Promise(resolve => setTimeout(resolve, 100));
        result = true;
      } else {
        result = await nativeModule.initialize(config);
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
  };

  const compute = async (request: ComputeRequest): Promise<EngineResult> => {
    if (!initialized) {
      return { success: false, message: 'Engine not initialized' };
    }

    try {
      if (isWeb || !nativeModule) {
        return mockCompute(request);
      }
      
      const resultJson = await nativeModule.compute(request);
      return JSON.parse(resultJson);
    } catch (error) {
      console.error('Engine compute error:', error);
      return { success: false, message: String(error) };
    }
  };

  const getInfo = async (): Promise<EngineInfo> => {
    try {
      if (isWeb || !nativeModule) {
        return { status: 'mock_initialized', name: 'MTSeaX Engine', version: '1.0.0', maxWorkers: 4 };
      }
      
      const infoJson = await nativeModule.getInfo();
      return JSON.parse(infoJson);
    } catch (error) {
      console.error('Engine getInfo error:', error);
      return { status: 'error' };
    }
  };

  const shutdown = async (): Promise<boolean> => {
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
  };

  useEffect(() => {
    initialize({ name: 'MTSeaX', version: '1.0.0', maxWorkers: 4 });
  }, []);

  return (
    <EngineContext.Provider value={{
      initialized,
      initializing,
      info,
      initialize,
      compute,
      getInfo,
      shutdown,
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

const mockCompute = (request: ComputeRequest): EngineResult => {
  const { operation, params } = request;
  
  switch (operation) {
    case 'add': {
      const a = (params.a as number) || 0;
      const b = (params.b as number) || 0;
      return { success: true, message: 'Addition completed (mock)', data: { result: a + b } };
    }
    case 'multiply': {
      const a = (params.a as number) || 0;
      const b = (params.b as number) || 0;
      return { success: true, message: 'Multiplication completed (mock)', data: { result: a * b } };
    }
    case 'fibonacci': {
      const n = (params.n as number) || 0;
      let a = 0, b = 1;
      for (let i = 2; i <= n; i++) {
        [a, b] = [b, a + b];
      }
      return { success: true, message: 'Fibonacci computed (mock)', data: { result: n <= 1 ? n : b } };
    }
    case 'echo': {
      return { success: true, message: 'Echo completed (mock)', data: { echo: params.message || '' } };
    }
    default:
      return { success: false, message: `Unknown operation: ${operation}` };
  }
};
