import { JSIModuleType, JSIModule } from 'react-native-jsi';

export interface JSIEngineInterface {
  initialize(config: string): boolean;
  compute(request: string): string;
  getInfo(): string;
  shutdown(): boolean;
}

declare global {
  interface JSIModules {
    MtseaxEngine: JSIEngineInterface;
  }
}

const MtseaxEngineJSI: JSIModuleType<JSIEngineInterface> = {
  name: 'MtseaxEngine',
  initialize(config: string): boolean {
    if (__DEV__) console.log('[JSI] Initialize called');
    return true;
  },
  compute(request: string): string {
    if (__DEV__) console.log('[JSI] Compute called:', request);
    return JSON.stringify({ success: true, message: 'Mock response', data: {} });
  },
  getInfo(): string {
    return JSON.stringify({ name: 'MTSeaX Engine', version: '1.0.0', status: 'initialized' });
  },
  shutdown(): boolean {
    if (__DEV__) console.log('[JSI] Shutdown called');
    return true;
  },
};

export default MtseaxEngineJSI;
