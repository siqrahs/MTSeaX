import React, { useState, useCallback, useEffect } from 'react';
import {
  View,
  Text,
  TextInput,
  TouchableOpacity,
  StyleSheet,
  ScrollView,
  ActivityIndicator,
  Alert,
  Platform,
  Modal,
  FlatList,
  SectionList,
  Switch,
} from 'react-native';
import DocumentPicker from 'react-native-document-picker';
import { useEngine, ScanProgress, ScanResult, InstalledApp, RiskScore, VariantAnalysis } from '../engine/EngineContext';

export const Dashboard: React.FC = () => {
  const {
    initialized,
    initializing,
    info,
    scanFile,
    scanUrl,
    getInstalledApps,
    scanInstalledApps,
    setApiKey,
    clearApiKey,
    analyzeRisk,
    detectVariants,
  } = useEngine();

  const [apiKey, setApiKeyState] = useState('');
  const [urlInput, setUrlInput] = useState('');
  const [results, setResults] = useState<ScanResult[]>([]);
  const [installedApps, setInstalledApps] = useState<InstalledApp[]>([]);
  const [selectedApps, setSelectedApps] = useState<Set<string>>(new Set());
  const [loading, setLoading] = useState<string | null>(null);
  const [scanProgress, setScanProgress] = useState<ScanProgress | null>(null);
  const [showApiKeyModal, setShowApiKeyModal] = useState(false);
  const [showResultsModal, setShowResultsModal] = useState<ScanResult | null>(null);
  const [showVariantAnalysis, setShowVariantAnalysis] = useState<VariantAnalysis | null>(null);
  const [showRiskBreakdown, setShowRiskBreakdown] = useState<RiskScore | null>(null);

  // Load installed apps on mount
  useEffect(() => {
    if (initialized) {
      loadInstalledApps();
    }
  }, [initialized]);

  const loadInstalledApps = async () => {
    try {
      const apps = await getInstalledApps();
      setInstalledApps(apps);
    } catch (error) {
      console.error('Failed to load installed apps:', error);
    }
  };

  const handleFileScan = async () => {
    try {
      const result = await DocumentPicker.pick({
        type: [DocumentPicker.types.allFiles],
        allowMultiSelection: false,
      });

      if (result && result.length > 0) {
        const file = result[0];
        await performScan(file.uri, file.name || 'Unknown', apiKey || undefined);
      }
    } catch (error: any) {
      if (DocumentPicker.isCancel(error)) {
        return; // User cancelled
      }
      Alert.alert('Error', 'Failed to pick file: ' + error.message);
    }
  };

  const handleUrlScan = async () => {
    if (!urlInput.trim()) {
      Alert.alert('Error', 'Please enter a URL');
      return;
    }
    await performScan(urlInput.trim(), urlInput.trim(), apiKey || undefined, true);
  };

  const performScan = async (target: string, displayName: string, apiKey?: string, isUrl = false) => {
    setLoading(isUrl ? 'url' : 'file');
    setScanProgress({ phase: 'Preparing', message: 'Starting scan...', percent: 0 });

    try {
      let result: ScanResult;
      if (isUrl) {
        result = await scanUrl(target, apiKey, setScanProgress);
      } else {
        result = await scanFile(target, apiKey, setScanProgress);
      }

      setResults(prev => [result, ...prev.slice(0, 19)]);
      setShowResultsModal(result);
    } catch (error: any) {
      Alert.alert('Scan Failed', error.message);
    } finally {
      setLoading(null);
      setScanProgress(null);
    }
  };

  const handleBatchScan = async () => {
    if (selectedApps.size === 0) {
      Alert.alert('Error', 'Please select at least one app');
      return;
    }

    const appsToScan = installedApps.filter(app => selectedApps.has(app.packageName));
    setLoading('batch');
    setScanProgress({ phase: 'Preparing', message: `Scanning ${appsToScan.length} apps...`, percent: 0 });

    try {
      const results = await scanInstalledApps(appsToScan, apiKey || undefined, setScanProgress);
      setResults(prev => [...results, ...prev].slice(0, 20));
      Alert.alert('Batch Scan Complete', `Scanned ${results.length} apps`);
    } catch (error: any) {
      Alert.alert('Batch Scan Failed', error.message);
    } finally {
      setLoading(null);
      setScanProgress(null);
    }
  };

  const toggleAppSelection = (packageName: string) => {
    setSelectedApps(prev => {
      const next = new Set(prev);
      if (next.has(packageName)) {
        next.delete(packageName);
      } else {
        next.add(packageName);
      }
      return next;
    });
  };

  const handleViewRiskBreakdown = async (result: ScanResult) => {
    setShowRiskBreakdown(result.riskScore);
  };

  const handleViewVariantAnalysis = async (result: ScanResult) => {
    setShowVariantAnalysis(result.variantAnalysis);
  };

  const handleApiKeySave = async () => {
    if (apiKey.trim()) {
      const success = await setApiKey(apiKey.trim());
      if (success) {
        setShowApiKeyModal(false);
        Alert.alert('Success', 'API key saved');
      } else {
        Alert.alert('Error', 'Failed to save API key');
      }
    }
  };

  const handleApiKeyClear = async () => {
    const success = await clearApiKey();
    if (success) {
      setApiKeyState('');
      Alert.alert('Success', 'API key cleared');
    } else {
      Alert.alert('Error', 'Failed to clear API key');
    }
  };

  if (!initialized && !initializing) {
    return (
      <View style={styles.container}>
        <Text style={styles.statusText}>Engine not initialized</Text>
      </View>
    );
  }

  return (
    <View style={styles.container}>
      {initializing && (
        <View style={styles.loadingContainer}>
          <ActivityIndicator size="large" color="#58a6ff" />
          <Text style={styles.loadingText}>Initializing Rust Engine...</Text>
        </View>
      )}

      {/* Engine Status */}
      <View style={styles.section}>
        <View style={styles.sectionHeader}>
          <Text style={styles.sectionTitle}>Engine Status</Text>
          <View style={[
            styles.statusDot,
            { backgroundColor: initialized ? '#3fb950' : '#f85149' }
          ]} />
        </View>
        <Text style={styles.statusText}>
          {initialized ? '🟢 Ready' : initializing ? '🟡 Initializing...' : '🔴 Not Initialized'}
        </Text>
        {info && (
          <Text style={styles.infoText}>
            {info.name} v{info.version} • Workers: {info.maxWorkers}
            {info.apiKeyConfigured !== undefined && (
              <> • API Key: {info.apiKeyConfigured ? '✓ Configured' : '✗ Not Set'}</>
            )}
          </Text>
        )}
      </View>

      {/* API Key Section */}
      <View style={styles.section}>
        <Text style={styles.sectionTitle}>VirusTotal API Key</Text>
        <View style={styles.inputRow}>
          <TextInput
            style={styles.input}
            value={apiKey}
            onChangeText={setApiKeyState}
            placeholder="Enter VirusTotal API Key"
            secureTextEntry
            secureTextEntryEnabled={true}
          />
          <TouchableOpacity style={[styles.button, styles.buttonSecondary]} onPress={() => setShowApiKeyModal(true)}>
            <Text style={styles.buttonText}>Manage</Text>
          </TouchableOpacity>
        </View>
        {apiKey && (
          <TouchableOpacity style={[styles.button, styles.buttonDanger]} onPress={handleApiKeyClear}>
            <Text style={styles.buttonText}>Clear Key</Text>
          </TouchableOpacity>
        )}
      </View>

      {/* Scan Progress */}
      {scanProgress && (
        <View style={styles.section}>
          <Text style={styles.sectionTitle}>Scan Progress</Text>
          <View style={styles.progressContainer}>
            <Text style={styles.progressText}>{scanProgress.phase}: {scanProgress.message}</Text>
            {scanProgress.percent !== undefined && (
              <View style={styles.progressBar}>
                <View
                  style={[
                    styles.progressFill,
                    { width: `${scanProgress.percent}%` }
                  ]}
                />
              </View>
            )}
            {scanProgress.currentFile && (
              <Text style={styles.progressFile}>File: {scanProgress.currentFile}</Text>
            )}
          </View>
        </View>
      )}

      {/* File/URL Scan */}
      <View style={styles.section}>
        <Text style={styles.sectionTitle}>Quick Scan</Text>
        <View style={styles.buttonRow}>
          <TouchableOpacity style={[styles.button, loading === 'file' && styles.buttonLoading]} onPress={handleFileScan} disabled={!!loading}>
            <Text style={styles.buttonText}>📁 Scan File</Text>
          </TouchableOpacity>
          <TouchableOpacity style={[styles.button, styles.buttonSecondary, loading === 'url' && styles.buttonLoading]} onPress={handleUrlScan} disabled={!!loading}>
            <Text style={styles.buttonText}>🔗 Scan URL</Text>
          </TouchableOpacity>
        </View>
        <TextInput
          style={styles.input}
          value={urlInput}
          onChangeText={setUrlInput}
          placeholder="https://example.com/file.apk"
        />
      </View>

      {/* Installed Apps */}
      <View style={styles.section}>
        <View style={styles.sectionHeader}>
          <Text style={styles.sectionTitle}>Installed Apps ({installedApps.length})</Text>
          {selectedApps.size > 0 && (
            <TouchableOpacity style={[styles.button, styles.buttonSecondary]} onPress={handleBatchScan}>
              <Text style={styles.buttonText}>Scan Selected ({selectedApps.size})</Text>
            </TouchableOpacity>
          )}
        </View>
        <FlatList
          data={installedApps}
          keyExtractor={item => item.packageName}
          renderItem={({ item }) => (
            <TouchableOpacity
              style={[
                styles.appItem,
                selectedApps.has(item.packageName) && styles.appItemSelected
              ]}
              onPress={() => toggleAppSelection(item.packageName)}
            >
              <View style={styles.appItemLeft}>
                <Text style={styles.appName}>{item.appName}</Text>
                <Text style={styles.appPackage}>{item.packageName}</Text>
                <Text style={styles.appVersion}>v{item.versionName} ({item.versionCode})</Text>
              </View>
              <View style={styles.appItemRight}>
                {selectedApps.has(item.packageName) && (
                  <View style={styles.checkmark} />
                )}
              </View>
            </TouchableOpacity>
          )}
          ListEmptyComponent={
            <Text style={styles.emptyText}>No apps found or permission denied</Text>
          }
        />
      </View>

      {/* Results */}
      <View style={styles.section}>
        <Text style={styles.sectionTitle}>Recent Scans ({results.length})</Text>
        {results.length === 0 ? (
          <Text style={styles.emptyText}>No scans yet</Text>
        ) : (
          <FlatList
            data={results}
            keyExtractor={(item, index) => index.toString()}
            renderItem={({ item, index }) => (
              <TouchableOpacity style={styles.resultCard} onPress={() => setShowResultsModal(item)}>
                <View style={styles.resultHeader}>
                  <View style={styles.resultIcon}>
                    <Text style={[
                      styles.verdictBadge,
                      { backgroundColor: getVerdictColor(item.verdict) }
                    ]}>
                      {item.verdict}
                    </Text>
                  </View>
                  <View style={styles.resultInfo}>
                    <Text style={styles.resultName}>{item.fileName}</Text>
                    <Text style={styles.resultMeta}>
                      {item.fileType} • {formatBytes(item.fileSize)} • {item.verdict}
                    </Text>
                    <Text style={styles.resultHash}>{item.fileHash.substring(0, 16)}...</Text>
                  </View>
                </View>
                <View style={styles.resultActions}>
                  <TouchableOpacity
                    style={styles.actionButton}
                    onPress={() => handleViewRiskBreakdown(item)}
                  >
                    <Text style={styles.actionButtonText}>Risk Breakdown</Text>
                  </TouchableOpacity>
                  <TouchableOpacity
                    style={styles.actionButton}
                    onPress={() => handleViewVariantAnalysis(item)}
                  >
                    <Text style={styles.actionButtonText}>Variant Analysis</Text>
                  </TouchableOpacity>
                </View>
              </TouchableOpacity>
            )}
          />
        )}
      </View>
    </View>
  );
};

// ============================================================================
// Helper Functions
// ============================================================================

const getVerdictColor = (verdict: string): string => {
  switch (verdict) {
    case 'Malicious': return '#f85149';
    case 'Suspicious': return '#d29922';
    case 'Harmless': return '#3fb950';
    case 'Undetected': return '#8b949e';
    default: return '#8b949e';
  }
};

const formatBytes = (bytes: number): string => {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
};

const formatRiskFactor = (factor: any): string => {
  return `${factor.category}: ${factor.description} (${factor.contribution.toFixed(1)}/100)`;
};

// ============================================================================
// Modals
// ============================================================================

const ApiKeyModal = ({ visible, onClose, apiKey, onSave, onClear }: any) => {
  if (!visible) return null;
  const [localKey, setLocalKey] = useState(apiKey);

  return (
    <Modal visible={visible} animationType="slide" transparent={true} onRequestClose={onClose}>
      <View style={styles.modalOverlay}>
        <View style={styles.modalContent}>
          <Text style={styles.modalTitle}>VirusTotal API Key</Text>
          <Text style={styles.modalText}>
            Enter your VirusTotal API key to enable scanning. Get a free key at
            {' '}
            <Text style={styles.linkText}>virustotal.com</Text>
            {' '}
            (4 requests/minute limit).
          </Text>
          <TextInput
            style={styles.input}
            value={localKey}
            onChangeText={setLocalKey}
            placeholder="YOUR_API_KEY"
            secureTextEntry
            autoCapitalize="none"
          />
          <View style={styles.modalButtons}>
            <TouchableOpacity style={[styles.button, styles.buttonSecondary]} onPress={onClose}>
              <Text style={styles.buttonText}>Cancel</Text>
            </TouchableOpacity>
            <TouchableOpacity style={styles.button} onPress={() => { onSave(localKey); }}>
              <Text style={styles.buttonText}>Save</Text>
            </TouchableOpacity>
          </View>
          {localKey && (
            <TouchableOpacity style={[styles.button, styles.buttonDanger]} onPress={onClear}>
              <Text style={styles.buttonText}>Clear Key</Text>
            </TouchableOpacity>
          )}
        </View>
      </View>
    </Modal>
  );
};

const ResultModal = ({ visible, onClose, result }: any) => {
  if (!visible || !result) return null;

  return (
    <Modal visible={visible} animationType="slide" transparent={true} onRequestClose={onClose}>
      <View style={styles.modalOverlay}>
        <View style={styles.modalContentLarge}>
          <View style={styles.modalHeader}>
            <Text style={styles.modalTitle}>Scan Result</Text>
            <TouchableOpacity onPress={onClose}>
              <Text style={styles.closeButton}>✕</Text>
            </TouchableOpacity>
          </View>
          <ScrollView>
            <View style={styles.detailSection}>
              <Text style={styles.detailTitle}>File Information</Text>
              <Text style={styles.detailRow}><Text style={styles.detailLabel}>Name:</Text> {result.fileName}</Text>
              <Text style={styles.detailRow}><Text style={styles.detailLabel}>Type:</Text> {result.fileType}</Text>
              <Text style={styles.detailRow}><Text style={styles.detailLabel}>Size:</Text> {formatBytes(result.fileSize)}</Text>
              <Text style={styles.detailRow}><Text style={styles.detailLabel}>SHA-256:</Text> {result.fileHash}</Text>
              <Text style={styles.detailRow}><Text style={styles.detailLabel}>Scanned:</Text> {new Date(result.timestamp).toLocaleString()}</Text>
            </View>
            <View style={styles.detailSection}>
              <Text style={styles.detailTitle}>Verdict</Text>
              <View style={styles.verdictDisplay}>
                <Text style={[
                  styles.verdictBadgeLarge,
                  { backgroundColor: getVerdictColor(result.verdict) }
                ]}>
                  {result.verdict}
                </Text>
              </View>
            </View>
            <View style={styles.detailSection}>
              <Text style={styles.detailTitle}>Risk Score: {result.riskScore.overall}/100</Text>
              <Text style={styles.detailRow}><Text style={styles.detailLabel}>Confidence:</Text> {(result.riskScore.confidence * 100).toFixed(0)}%</Text>
              <Text style={styles.detailRow}><Text style={styles.detailLabel}>Detection Ratio:</Text> {(result.riskScore.detectionRatio * 100).toFixed(2)}%</Text>
              <View style={styles.riskFactors}>
                {result.riskScore.factors.map((factor: any, i: number) => (
                  factor.contribution > 0 && (
                    <Text key={i} style={styles.riskFactor}>
                      {factor.category}: {factor.description} ({factor.contribution.toFixed(1)})
                    </Text>
                  )
                ))}
              </View>
            </View>
          </ScrollView>
        </View>
      </View>
    </Modal>
  );
};

const VariantModal = ({ visible, onClose, analysis }: any) => {
  if (!visible || !analysis) return null;

  return (
    <Modal visible={visible} animationType="slide" transparent={true} onRequestClose={onClose}>
      <View style={styles.modalOverlay}>
        <View style={styles.modalContent}>
          <View style={styles.modalHeader}>
            <Text style={styles.modalTitle}>Variant Analysis</Text>
            <TouchableOpacity onPress={onClose}>
              <Text style={styles.closeButton}>✕</Text>
            </TouchableOpacity>
          </View>
          <ScrollView>
            <View style={styles.detailSection}>
              <Text style={styles.detailTitle}>Classification</Text>
              <Text style={styles.detailRow}><Text style={styles.detailLabel}>Family:</Text> {analysis.family}</Text>
              <Text style={styles.detailRow}><Text style={styles.detailLabel}>Variant:</Text> {analysis.variant}</Text>
              <Text style={styles.detailRow}><Text style={styles.detailLabel}>Confidence:</Text> {(analysis.confidence * 100).toFixed(0)}%</Text>
            </View>
            {analysis.threatNames.length > 0 && (
              <View style={styles.detailSection}>
                <Text style={styles.detailTitle}>Threat Names</Text>
                {analysis.threatNames.map((name: string, i: number) => (
                  <Text key={i} style={styles.detailRow}>• {name}</Text>
                ))}
              </View>
            )}
            {analysis.yaraRules.length > 0 && (
              <View style={styles.detailSection}>
                <Text style={styles.detailTitle}>YARA Rules ({analysis.yaraRules.length})</Text>
                {analysis.yaraRules.slice(0, 10).map((rule: string, i: number) => (
                  <Text key={i} style={styles.detailRow}>• {rule}</Text>
                ))}
              </View>
            )}
            {analysis.behaviorPatterns.length > 0 && (
              <View style={styles.detailSection}>
                <Text style={styles.detailTitle}>Behavior Patterns</Text>
                {analysis.behaviorPatterns.map((pattern: string, i: number) => (
                  <Text key={i} style={styles.detailRow}>• {pattern}</Text>
                ))}
              </View>
            )}
            {analysis.lineage.length > 0 && (
              <View style={styles.detailSection}>
                <Text style={styles.detailTitle}>Lineage</Text>
                {analysis.lineage.map((node: any, i: number) => (
                  <Text key={i} style={styles.detailRow}>
                    {node.variantLabel} - {node.threatName} ({node.detectionCount} detections)
                  </Text>
                ))}
              </View>
            )}
            {analysis.similarSamples.length > 0 && (
              <View style={styles.detailSection}>
                <Text style={styles.detailTitle}>Similar Samples</Text>
                {analysis.similarSamples.map((sample: any, i: number) => (
                  <Text key={i} style={styles.detailRow}>
                    {sample.sha256.substring(0, 16)}... - {(sample.similarity * 100).toFixed(0)}% similar
                  </Text>
                ))}
              </View>
            )}
          </ScrollView>
        </View>
      </View>
    </Modal>
  );
};

const RiskBreakdownModal = ({ visible, onClose, riskScore }: any) => {
  if (!visible || !riskScore) return null;

  const breakdown = riskScore.breakdown;
  const categories = [
    { key: 'engineDetection', label: 'Engine Detection', value: breakdown.engineDetection, max: 30 },
    { key: 'threatClassification', label: 'Threat Classification', value: breakdown.threatClassification, max: 15 },
    { key: 'sandboxBehavior', label: 'Sandbox Behavior', value: breakdown.sandboxBehavior, max: 15 },
    { key: 'yaraMatches', label: 'YARA Matches', value: breakdown.yaraMatches, max: 10 },
    { key: 'sigmaMatches', label: 'Sigma Matches', value: breakdown.sigmaMatches, max: 5 },
    { key: 'communityVotes', label: 'Community Votes', value: breakdown.communityVotes, max: 5 },
    { key: 'reputation', label: 'Reputation', value: breakdown.reputation, max: 5 },
    { key: 'androidPermissions', label: 'Android Permissions', value: breakdown.androidPermissions, max: 8 },
    { key: 'certificateTrust', label: 'Certificate Trust', value: breakdown.certificateTrust, max: 3 },
    { key: 'codeObfuscation', label: 'Code Obfuscation', value: breakdown.codeObfuscation, max: 2 },
    { key: 'networkIndicators', label: 'Network Indicators', value: breakdown.networkIndicators, max: 1 },
    { key: 'fileAnomalies', label: 'File Anomalies', value: breakdown.fileAnomalies, max: 1 },
  ];

  return (
    <Modal visible={visible} animationType="slide" transparent={true} onRequestClose={onClose}>
      <View style={styles.modalOverlay}>
        <View style={styles.modalContent}>
          <View style={styles.modalHeader}>
            <Text style={styles.modalTitle}>Risk Breakdown</Text>
            <TouchableOpacity onPress={onClose}>
              <Text style={styles.closeButton}>✕</Text>
            </TouchableOpacity>
          </View>
          <ScrollView>
            <Text style={styles.detailTitle}>Overall Score: {riskScore.overall}/100 (Confidence: {(riskScore.confidence * 100).toFixed(0)}%)</Text>
            {categories.map((cat) => (
              cat.value > 0 && (
                <View key={cat.key} style={styles.breakdownItem}>
                  <View style={styles.breakdownHeader}>
                    <Text style={styles.breakdownLabel}>{cat.label}</Text>
                    <Text style={styles.breakdownValue}>{cat.value}/{cat.max}</Text>
                  </View>
                  <View style={styles.breakdownBar}>
                    <View
                      style={[
                        styles.breakdownFill,
                        { width: `${(cat.value / cat.max) * 100}%` }
                      ]}
                    />
                  </View>
                </View>
              )
            ))}
          </ScrollView>
        </View>
      </View>
    </Modal>
  );
};

// ============================================================================
// Styles
// ============================================================================

const styles = StyleSheet.create({
  container: {
    width: '100%',
    maxWidth: 400,
    paddingBottom: 40,
  },
  section: {
    marginBottom: 16,
    padding: 16,
    backgroundColor: '#161b22',
    borderRadius: 12,
    borderWidth: 1,
    borderColor: '#30363d',
  },
  sectionHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 12,
  },
  sectionTitle: {
    fontSize: 16,
    fontWeight: '600',
    color: '#e6edf3',
  },
  statusDot: {
    width: 10,
    height: 10,
    borderRadius: 5,
  },
  statusText: {
    fontSize: 14,
    color: '#8b949e',
    marginBottom: 4,
  },
  infoText: {
    fontSize: 12,
    color: '#8b949e',
  },
  loadingContainer: {
    alignItems: 'center',
    padding: 20,
  },
  loadingText: {
    marginTop: 8,
    color: '#8b949e',
  },
  inputRow: {
    flexDirection: 'row',
    gap: 8,
    marginBottom: 8,
  },
  input: {
    flex: 1,
    backgroundColor: '#0d1117',
    borderWidth: 1,
    borderColor: '#30363d',
    borderRadius: 8,
    padding: 12,
    color: '#e6edf3',
    fontSize: 14,
  },
  buttonRow: {
    flexDirection: 'row',
    gap: 8,
  },
  button: {
    flex: 1,
    padding: 12,
    borderRadius: 8,
    alignItems: 'center',
    backgroundColor: '#238636',
  },
  buttonSecondary: {
    backgroundColor: '#1f6feb',
  },
  buttonDanger: {
    backgroundColor: '#da3633',
  },
  buttonLoading: {
    opacity: 0.6,
  },
  buttonText: {
    color: '#ffffff',
    fontWeight: '600',
    fontSize: 13,
  },
  progressContainer: {
    padding: 8,
  },
  progressText: {
    fontSize: 13,
    color: '#e6edf3',
    marginBottom: 8,
  },
  progressBar: {
    height: 6,
    backgroundColor: '#0d1117',
    borderRadius: 3,
    overflow: 'hidden',
    marginBottom: 8,
  },
  progressFill: {
    height: '100%',
    backgroundColor: '#58a6ff',
    borderRadius: 3,
  },
  progressFile: {
    fontSize: 11,
    color: '#8b949e',
  },
  appItem: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    padding: 12,
    backgroundColor: '#0d1117',
    borderRadius: 8,
    borderWidth: 1,
    borderColor: '#30363d',
    marginBottom: 8,
  },
  appItemSelected: {
    borderColor: '#58a6ff',
    backgroundColor: '#0d1117',
  },
  appItemLeft: {
    flex: 1,
  },
  appName: {
    fontSize: 14,
    fontWeight: '600',
    color: '#e6edf3',
  },
  appPackage: {
    fontSize: 12,
    color: '#8b949e',
    marginTop: 2,
  },
  appVersion: {
    fontSize: 11,
    color: '#6e7681',
    marginTop: 1,
  },
  appItemRight: {
    marginLeft: 12,
  },
  checkmark: {
    width: 20,
    height: 20,
    borderRadius: 10,
    borderWidth: 2,
    borderColor: '#58a6ff',
    backgroundColor: '#58a6ff',
  },
  emptyText: {
    color: '#484f58',
    textAlign: 'center',
    padding: 20,
  },
  resultCard: {
    backgroundColor: '#0d1117',
    borderRadius: 8,
    borderWidth: 1,
    borderColor: '#30363d',
    padding: 12,
    marginBottom: 8,
  },
  resultHeader: {
    flexDirection: 'row',
    gap: 12,
    marginBottom: 8,
  },
  resultIcon: {
    flexShrink: 0,
  },
  verdictBadge: {
    paddingHorizontal: 8,
    paddingVertical: 2,
    borderRadius: 4,
    fontSize: 10,
    fontWeight: '600',
    color: '#fff',
  },
  verdictBadgeLarge: {
    paddingHorizontal: 16,
    paddingVertical: 8,
    borderRadius: 8,
    fontSize: 16,
    fontWeight: '600',
    color: '#fff',
  },
  verdictDisplay: {
    alignItems: 'center',
    paddingVertical: 8,
  },
  resultInfo: {
    flex: 1,
  },
  resultName: {
    fontSize: 14,
    fontWeight: '600',
    color: '#e6edf3',
  },
  resultMeta: {
    fontSize: 12,
    color: '#8b949e',
    marginTop: 2,
  },
  resultHash: {
    fontSize: 11,
    color: '#6e7681',
    fontFamily: 'monospace',
    marginTop: 1,
  },
  resultActions: {
    flexDirection: 'row',
    gap: 8,
    marginTop: 8,
    paddingTop: 8,
    borderTopWidth: 1,
    borderTopColor: '#30363d',
  },
  actionButton: {
    flex: 1,
    padding: 8,
    borderRadius: 6,
    alignItems: 'center',
    backgroundColor: '#21262d',
  },
  actionButtonText: {
    fontSize: 11,
    color: '#e6edf3',
    fontWeight: '500',
  },
  modalOverlay: {
    flex: 1,
    backgroundColor: 'rgba(0,0,0,0.7)',
    justifyContent: 'center',
    alignItems: 'center',
    padding: 20,
  },
  modalContent: {
    backgroundColor: '#161b22',
    borderRadius: 12,
    borderWidth: 1,
    borderColor: '#30363d',
    padding: 20,
    width: '100%',
    maxWidth: 400,
    maxHeight: '80%',
  },
  modalContentLarge: {
    backgroundColor: '#161b22',
    borderRadius: 12,
    borderWidth: 1,
    borderColor: '#30363d',
    width: '100%',
    maxWidth: 400,
    maxHeight: '85%',
  },
  modalHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 16,
  },
  modalTitle: {
    fontSize: 18,
    fontWeight: '600',
    color: '#e6edf3',
  },
  closeButton: {
    fontSize: 24,
    color: '#8b949e',
  },
  modalText: {
    fontSize: 13,
    color: '#8b949e',
    marginBottom: 12,
    lineHeight: 20,
  },
  linkText: {
    color: '#58a6ff',
    textDecorationLine: 'underline',
  },
  modalButtons: {
    flexDirection: 'row',
    gap: 8,
    marginTop: 16,
  },
  detailSection: {
    marginBottom: 20,
    paddingBottom: 16,
    borderBottomWidth: 1,
    borderBottomColor: '#30363d',
  },
  detailTitle: {
    fontSize: 14,
    fontWeight: '600',
    color: '#e6edf3',
    marginBottom: 8,
  },
  detailRow: {
    fontSize: 13,
    color: '#e6edf3',
    marginBottom: 4,
    lineHeight: 20,
  },
  detailLabel: {
    fontWeight: '600',
    color: '#8b949e',
  },
  riskFactors: {
    marginTop: 8,
  },
  riskFactor: {
    fontSize: 12,
    color: '#8b949e',
    marginBottom: 4,
    padding: 8,
    backgroundColor: '#0d1117',
    borderRadius: 6,
    borderWidth: 1,
    borderColor: '#30363d',
  },
  breakdownItem: {
    marginBottom: 12,
  },
  breakdownHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    marginBottom: 4,
  },
  breakdownLabel: {
    fontSize: 13,
    color: '#e6edf3',
  },
  breakdownValue: {
    fontSize: 13,
    color: '#8b949e',
  },
  breakdownBar: {
    height: 6,
    backgroundColor: '#0d1117',
    borderRadius: 3,
    overflow: 'hidden',
  },
  breakdownFill: {
    height: '100%',
    backgroundColor: '#58a6ff',
    borderRadius: 3,
  },
});
