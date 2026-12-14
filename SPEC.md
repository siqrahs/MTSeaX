# MTSeaX - Virus Analysis App Specification

## Project Overview

**MTSeaX** is a mobile app that analyzes Android applications for virus/malware risks using VirusTotal API, with advanced variant detection and risk classification performed entirely in a Rust engine. The React Native frontend provides the UI only.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      React Native UI (TypeScript)               │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐              │
│  │  Scanner    │  │  Results    │  │  Variant    │              │
│  │  Screen     │  │  Screen     │  │  Analysis   │              │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘              │
│         │                │                │                      │
│         └────────────────┼────────────────┘                      │
│                          ▼                                       │
│              ┌─────────────────────┐                             │
│              │   EngineContext     │  (JSI Bridge)               │
│              │   (TypeScript)      │                             │
│              └──────────┬──────────┘                             │
└─────────────────────────┼────────────────────────────────────────┘
                          ▼
              ┌─────────────────────┐
              │   JSI Bridge (C++)  │  libmtseax_engine_jsi.so
              └──────────┬──────────┘
                         ▼
              ┌─────────────────────┐
              │  Rust Engine        │  libmtseax_engine.so (cdylib)
              │  • VirusTotal API   │
              │  • Risk Analysis    │
              │  • Variant Detection│
              │  • Report Generator │
              └─────────────────────┘
```

## Core Features

### 1. VirusTotal Integration (Rust)
- File upload (≤32MB direct, >32MB via upload URL)
- URL submission and analysis
- File/URL report retrieval with polling
- Rate limit handling (4 requests/min for free tier)
- API key management (encrypted storage)

### 2. Risk Analysis Engine (Rust)
- **Threat Classification**: Malicious / Suspicious / Harmless / Undetected
- **Engine Consensus**: Aggregate 70+ AV engine results
- **Risk Scoring**: 0-100 scale based on:
  - Detection ratio (malicious / total)
  - Threat categories (trojan, ransomware, spyware, etc.)
  - Sandbox verdicts
  - YARA rule matches
  - Sigma rule matches
  - Community votes
  - Reputation score

### 3. Variant Detection (Rust)
- **Family Identification**: Group detections by malware family
- **Variant Clustering**: Compare threat names, YARA rules, behavior patterns
- **Lineage Tracking**: First submission date, evolution timeline
- **Similarity Scoring**: Compare new samples against known variants

### 4. Android-Specific Analysis (Rust)
- **Androguard Parsing**: Package name, activities, services, receivers, providers
- **Permission Risk**: Dangerous permissions, custom permissions
- **Certificate Analysis**: Self-signed, debug certs, known malware certs
- **Risk Indicators**: Embedded DEX, native libraries, obfuscation
- **Component Exposure**: Exported components without permissions

### 5. React Native UI (TypeScript)
- **Scanner Screen**: File picker, URL input, installed apps list
- **Progress Screen**: Real-time upload/analysis polling
- **Results Screen**: Verdict badge, detection ratio, engine details
- **Variant Analysis Screen**: Family tree, timeline, similar samples
- **History Screen**: Past scans with filtering
- **Settings**: API key, theme, auto-scan options

## Data Models

### VirusTotal API Models (from Veto project)
```rust
// Core response structures
struct FileReportResponse { data: ReportData }
struct ReportData { id, type, attributes: ReportAttributes, attributes_raw: JsonObject }
struct ReportAttributes {
    last_analysis_stats: AnalysisStats,
    last_analysis_results: HashMap<String, EngineResult>,
    meaningful_name, names, size, magic, type_description,
    md5, sha1, sha256, ssdeep, tlsh, vhash,
    reputation, total_votes, tags,
    first_submission_date, last_analysis_date,
    popular_threat_classification,
    sandbox_verdicts, crowdsourced_yara_results,
    sigma_analysis_stats, crowdsourced_ids_stats,
    androguard: Option<AndroguardInfo>,
    signature_info, pe_info, exiftool, bundle_info,
    // URL-specific fields
}
```

### Internal Risk Models (Rust)
```rust
enum Verdict { Malicious, Suspicious, Harmless, Undetected, Error }

struct RiskScore {
    overall: u8,           // 0-100
    detection_ratio: f32,  // malicious / total
    confidence: f32,       // 0.0-1.0
    factors: Vec<RiskFactor>,
}

struct RiskFactor {
    category: RiskCategory,
    weight: f32,
    value: f32,
    description: String,
}

enum RiskCategory {
    EngineDetection,
    ThreatClassification,
    SandboxBehavior,
    YaraMatches,
    SigmaMatches,
    CommunityVotes,
    Reputation,
    AndroidPermissions,
    CertificateTrust,
    CodeObfuscation,
}

struct VariantAnalysis {
    family: String,
    variant: String,
    confidence: f32,
    lineage: Vec<VariantNode>,
    similar_samples: Vec<SimilarSample>,
    yara_rules: Vec<String>,
    behavior_patterns: Vec<String>,
}

struct VariantNode {
    sha256: String,
    first_seen: DateTime,
    threat_name: String,
    variant_label: String,
}

struct SimilarSample {
    sha256: String,
    similarity: f32,
    shared_yara: Vec<String>,
    shared_behavior: Vec<String>,
}
```

## API Endpoints (VirusTotal v3)

| Operation | Endpoint | Method |
|-----------|----------|--------|
| File Report | `/files/{id}` | GET |
| URL Submit | `/urls` | POST |
| URL Report | `/urls/{id}` | GET |
| File Upload | `/files` | POST (multipart) |
| Upload URL | `/files/upload_url` | GET |
| Upload to URL | `{upload_url}` | POST (multipart) |
| Analysis Status | `/analyses/{id}` | GET |

## Polling Strategy (from Veto)

- **Analysis Polling**: 15s → 75s exponential backoff, max 6 min
- **Report Population**: 5s → 30s (factor 1.8), max 5 retries
- **Rate Limit**: Respect `Retry-After` header, max 120s wait

## Security Requirements

- API Key: AES-256-GCM encrypted in Android Keystore
- No analytics, no tracking, no ads
- Network Security Config: Cleartext only for localhost (dev)
- Certificate pinning for VirusTotal API (optional)

## Build Targets

- **Android**: arm64-v8a, armeabi-v7a, x86, x86_64 (APK)
- **iOS**: arm64 (future)
- **Web**: Mock engine for development

## Dependencies

### Rust (Cargo.toml)
```toml
[dependencies]
reqwest = { version = "0.12", features = ["json", "rustls-tls", "multipart"] }
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
tokio = { version = "1.0", features = ["full"] }
thiserror = "1.0"
chrono = { version = "0.4", features = ["serde"] }
uuid = { version = "1.0", features = ["serde", "v4"] }
base64 = "0.22"
sha2 = "0.10"
ring = "0.17"  # for crypto
android_logger = "0.16"  # Android logging
jni = { version = "0.21", features = ["auto-initialize"] }  # JNI bindings
```

### React Native (package.json)
```json
{
  "dependencies": {
    "react": "18.2.0",
    "react-native": "0.73.6",
    "react-native-jsi": "^0.1.0",
    "react-native-document-picker": "^9.2.0",
    "react-native-fs": "^2.20.0",
    "@react-navigation/native": "^6.1.0",
    "@react-navigation/stack": "^6.3.0",
    "react-native-safe-area-context": "^4.8.0",
    "react-native-screens": "^3.29.0",
    "react-native-gesture-handler": "^2.14.0"
  }
}
```

## Error Handling

| Error Type | User Message | Recovery |
|------------|--------------|----------|
| Network | "Connection failed" | Retry button |
| Rate Limit | "API limit reached. Wait X seconds." | Auto-retry after delay |
| Invalid API Key | "Invalid VirusTotal API key" | Settings → Re-enter key |
| File Too Large | "File exceeds 650MB limit" | N/A |
| Analysis Timeout | "Analysis taking longer than expected" | Continue polling in background |
| Parse Error | "Failed to parse analysis result" | Report bug |

## Testing Strategy

### Rust Unit Tests
- Risk scoring algorithms
- Variant detection logic
- JSON parsing for all VT models
- Polling state machines

### Integration Tests
- Mock VirusTotal server (wiremock)
- End-to-end scan flow
- JSI bridge communication

### React Native Tests
- Component rendering (Jest + React Native Testing Library)
- Navigation flows
- Engine context integration

## Performance Targets

- Engine initialization: < 500ms
- File hashing (SHA-256): < 100ms for 100MB
- Risk analysis: < 200ms
- Variant detection: < 500ms
- JSI round-trip: < 10ms
- APK size (release): < 15MB

## Future Extensions

- Offline signature database (ClamAV integration)
- ML-based anomaly detection (TensorFlow Lite)
- Cloud backup of scan history (user-opt-in)
- Threat intelligence feed integration
- Custom YARA rule upload
