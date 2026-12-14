import React from 'react';
import { StyleSheet, Text, View, SafeAreaView, ScrollView } from 'react-native';
import { EngineProvider } from './engine/EngineContext';
import { Dashboard } from './components/Dashboard';

const App: React.FC = () => {
  return (
    <EngineProvider>
      <SafeAreaView style={styles.container}>
        <ScrollView contentContainerStyle={styles.scrollContent}>
          <Text style={styles.title}>MTSeaX</Text>
          <Text style={styles.subtitle}>Rust Engine + React Native UI</Text>
          <Dashboard />
        </ScrollView>
      </SafeAreaView>
    </EngineProvider>
  );
};

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#0d1117',
  },
  scrollContent: {
    flexGrow: 1,
    padding: 20,
    alignItems: 'center',
  },
  title: {
    fontSize: 32,
    fontWeight: '700',
    color: '#58a6ff',
    marginBottom: 4,
    letterSpacing: 2,
  },
  subtitle: {
    fontSize: 14,
    color: '#8b949e',
    marginBottom: 32,
  },
});

export default App;
