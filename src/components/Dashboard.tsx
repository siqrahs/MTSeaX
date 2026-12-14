import React, { useState } from 'react';
import { View, Text, TextInput, TouchableOpacity, StyleSheet, ScrollView, ActivityIndicator } from 'react-native';
import { useEngine, ComputeRequest } from '../engine/EngineContext';

export const Dashboard: React.FC = () => {
  const { initialized, initializing, info, compute, getInfo, shutdown } = useEngine();
  const [inputA, setInputA] = useState('10');
  const [inputB, setInputB] = useState('5');
  const [fibInput, setFibInput] = useState('10');
  const [echoInput, setEchoInput] = useState('Hello from Rust!');
  const [results, setResults] = useState<string[]>([]);
  const [loading, setLoading] = useState<string | null>(null);

  const addResult = (msg: string) => {
    setResults(prev => [msg, ...prev.slice(0, 9)]);
  };

  const handleCompute = async (operation: string, params: Record<string, unknown>) => {
    setLoading(operation);
    const request: ComputeRequest = { operation, params };
    const result = await compute(request);
    setLoading(null);
    
    if (result.success) {
      addResult(`✓ ${operation}: ${JSON.stringify(result.data)}`);
    } else {
      addResult(`✗ ${operation}: ${result.message}`);
    }
  };

  const handleAdd = () => handleCompute('add', { a: parseFloat(inputA), b: parseFloat(inputB) });
  const handleMultiply = () => handleCompute('multiply', { a: parseFloat(inputA), b: parseFloat(inputB) });
  const handleFibonacci = () => handleCompute('fibonacci', { n: parseInt(fibInput) });
  const handleEcho = () => handleCompute('echo', { message: echoInput });

  const handleGetInfo = async () => {
    setLoading('info');
    const engineInfo = await getInfo();
    setLoading(null);
    addResult(`ℹ Engine Info: ${JSON.stringify(engineInfo)}`);
  };

  const handleShutdown = async () => {
    setLoading('shutdown');
    const result = await shutdown();
    setLoading(null);
    addResult(result ? '✓ Engine shutdown' : '✗ Shutdown failed');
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

      <View style={styles.section}>
        <Text style={styles.sectionTitle}>Engine Status</Text>
        <Text style={styles.statusText}>
          {initialized ? '🟢 Initialized' : '🔴 Not Initialized'}
        </Text>
        {info && (
          <Text style={styles.infoText}>
            {info.name} v{info.version} • Workers: {info.maxWorkers}
          </Text>
        )}
      </View>

      <View style={styles.section}>
        <Text style={styles.sectionTitle}>Arithmetic Operations</Text>
        <View style={styles.inputRow}>
          <TextInput
            style={styles.input}
            value={inputA}
            onChangeText={setInputA}
            placeholder="A"
            keyboardType="numeric"
          />
          <TextInput
            style={styles.input}
            value={inputB}
            onChangeText={setInputB}
            placeholder="B"
            keyboardType="numeric"
          />
        </View>
        <View style={styles.buttonRow}>
          <TouchableOpacity style={[styles.button, loading === 'add' && styles.buttonLoading]} onPress={handleAdd} disabled={!!loading}>
            <Text style={styles.buttonText}>Add</Text>
          </TouchableOpacity>
          <TouchableOpacity style={[styles.button, loading === 'multiply' && styles.buttonLoading]} onPress={handleMultiply} disabled={!!loading}>
            <Text style={styles.buttonText}>Multiply</Text>
          </TouchableOpacity>
        </View>
      </View>

      <View style={styles.section}>
        <Text style={styles.sectionTitle}>Fibonacci</Text>
        <TextInput
          style={styles.input}
          value={fibInput}
          onChangeText={setFibInput}
          placeholder="n (0-90)"
          keyboardType="numeric"
        />
        <TouchableOpacity style={[styles.button, loading === 'fibonacci' && styles.buttonLoading]} onPress={handleFibonacci} disabled={!!loading}>
          <Text style={styles.buttonText}>Compute Fibonacci</Text>
        </TouchableOpacity>
      </View>

      <View style={styles.section}>
        <Text style={styles.sectionTitle}>Echo Test</Text>
        <TextInput
          style={styles.input}
          value={echoInput}
          onChangeText={setEchoInput}
          placeholder="Message to echo"
        />
        <TouchableOpacity style={[styles.button, loading === 'echo' && styles.buttonLoading]} onPress={handleEcho} disabled={!!loading}>
          <Text style={styles.buttonText}>Echo</Text>
        </TouchableOpacity>
      </View>

      <View style={styles.section}>
        <Text style={styles.sectionTitle}>Engine Controls</Text>
        <View style={styles.buttonRow}>
          <TouchableOpacity style={[styles.button, styles.buttonSecondary, loading === 'info' && styles.buttonLoading]} onPress={handleGetInfo} disabled={!!loading}>
            <Text style={styles.buttonText}>Get Info</Text>
          </TouchableOpacity>
          <TouchableOpacity style={[styles.button, styles.buttonDanger, loading === 'shutdown' && styles.buttonLoading]} onPress={handleShutdown} disabled={!!loading}>
            <Text style={styles.buttonText}>Shutdown</Text>
          </TouchableOpacity>
        </View>
      </View>

      <View style={styles.section}>
        <Text style={styles.sectionTitle}>Results</Text>
        <ScrollView style={styles.resultsContainer}>
          {results.length === 0 ? (
            <Text style={styles.emptyText}>No results yet</Text>
          ) : (
            results.map((result, index) => (
              <Text key={index} style={styles.resultItem}>{result}</Text>
            ))
          )}
        </ScrollView>
      </View>
    </View>
  );
};

const styles = StyleSheet.create({
  container: {
    width: '100%',
    maxWidth: 400,
  },
  section: {
    marginBottom: 24,
    padding: 16,
    backgroundColor: '#161b22',
    borderRadius: 12,
    borderWidth: 1,
    borderColor: '#30363d',
  },
  sectionTitle: {
    fontSize: 16,
    fontWeight: '600',
    color: '#e6edf3',
    marginBottom: 12,
  },
  statusText: {
    fontSize: 14,
    color: '#8b949e',
  },
  infoText: {
    fontSize: 12,
    color: '#8b949e',
    marginTop: 4,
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
    gap: 12,
    marginBottom: 12,
  },
  input: {
    flex: 1,
    backgroundColor: '#0d1117',
    borderWidth: 1,
    borderColor: '#30363d',
    borderRadius: 8,
    padding: 12,
    color: '#e6edf3',
    fontSize: 16,
  },
  buttonRow: {
    flexDirection: 'row',
    gap: 12,
  },
  button: {
    flex: 1,
    padding: 14,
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
    fontSize: 14,
  },
  resultsContainer: {
    maxHeight: 200,
  },
  emptyText: {
    color: '#484f58',
    textAlign: 'center',
    padding: 20,
  },
  resultItem: {
    fontSize: 12,
    color: '#e6edf3',
    fontFamily: 'monospace',
    padding: 8,
    marginBottom: 4,
    backgroundColor: '#0d1117',
    borderRadius: 6,
    borderWidth: 1,
    borderColor: '#30363d',
  },
});
