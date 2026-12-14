# MTSeaX

React Native UI + Rust Engine for high-performance computation.

## Architecture

```
┌─────────────────┐     JSI Bridge      ┌─────────────────┐
│  React Native   │ ◄─────────────────► │  Rust Engine    │
│  (TypeScript)   │   C++ / JSI         │  (cdylib)       │
└─────────────────┘                     └─────────────────┘
       │                                       │
       ▼                                       ▼
   UI Only                              All Logic
```

- **React Native**: Pure UI layer (Dashboard, inputs, results display)
- **Rust**: All business logic (arithmetic, fibonacci, echo, future extensions)
- **JSI**: Direct C++ bridge for zero-overhead communication

## Features

- Add / Multiply / Fibonacci / Echo operations
- Real-time Rust engine communication via JSI
- Cross-platform (Android, iOS, Web mock)
- GitHub Actions CI/CD for APK builds

## Project Structure

```
MTSeaX/
├── rust-engine/           # Rust cdylib
│   ├── Cargo.toml
│   └── src/lib.rs
├── src/                   # React Native app
│   ├── App.tsx
│   ├── engine/            # Engine context & hooks
│   │   └── EngineContext.tsx
│   ├── components/        # UI components
│   │   └── Dashboard.tsx
│   └── jsi/               # JSI TypeScript definitions
│       └── MtseaxEngineJSI.ts
├── jsi/                   # C++ JSI bridge
│   ├── MtseaxEngineJSI.cpp
│   ├── MtseaxEngineJSI.h
│   └── CMakeLists.txt
├── android/               # Android app
│   ├── app/src/main/cpp/  # JSI bridge (copied from jsi/)
│   ├── build.gradle
│   └── settings.gradle
├── .github/workflows/     # CI/CD
│   └── build.yml
├── package.json
├── metro.config.js
├── babel.config.js
├── tsconfig.json
└── react-native.config.js
```

## Development

### Prerequisites

- Node.js 18+
- Rust 1.79+
- Android Studio / NDK 26c
- JDK 17

### Install Dependencies

```bash
npm install
```

### Build Rust Engine (Local)

```bash
cd rust-engine
rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android
cargo build --release --target aarch64-linux-android
```

### Run Android

```bash
npm run android
```

### Run Metro Bundler

```bash
npm start
```

## GitHub Actions Build

The workflow automatically:
1. Builds Rust engine for all Android ABIs (arm64, armv7, x86, x86_64)
2. Builds React Native Android APK (Debug & Release)
3. Creates GitHub Release with APK on version tags

### Trigger Release

```bash
git tag v1.0.0
git push origin v1.0.0
```

## Adding New Operations

1. **Rust** (`rust-engine/src/lib.rs`):
   ```rust
   "my_operation" => {
       let param = request.params.get("param").and_then(|v| v.as_f64()).unwrap_or(0.0);
       EngineResult { success: true, message: "Done", data: Some(json!({ "result": param * 2 })) }
   }
   ```

2. **React Native** (`src/components/Dashboard.tsx`):
   ```typescript
   const handleMyOp = () => handleCompute('my_operation', { param: parseFloat(input) });
   ```

No C++/JSI changes needed - the bridge passes JSON strings directly.

## License

MIT
