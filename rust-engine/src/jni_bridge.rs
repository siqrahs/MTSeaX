//! JNI Bridge for Android integration

use jni::objects::{JClass, JString, JObject, JValue};
use jni::sys::{jstring, jboolean, jint, jlong};
use jni::JNIEnv;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use once_cell::sync::Lazy;

use crate::models::{EngineConfig, ComputeRequest, EngineResult, EngineInfo, FileReportResponse, RiskScore, VariantAnalysis, ScanResult, ScanProgress, ScanPhase, InstalledApp, Verdict};
use crate::scanner::Scanner;
use crate::risk::RiskAnalyzer;
use crate::variant::VariantDetector;

/// Engine state shared across JNI calls
pub struct EngineState {
    config: Option<EngineConfig>,
    scanner: Option<Scanner>,
    api_key_encrypted: Option<String>,
}

impl EngineState {
    pub fn new() -> Self {
        Self {
            config: None,
            scanner: None,
            api_key_encrypted: None,
        }
    }

    pub fn with_config(config: EngineConfig) -> Self {
        let scanner = Scanner::new(&config);
        Self {
            config: Some(config),
            scanner: Some(scanner),
            api_key_encrypted: None,
        }
    }

    pub fn process_request(&self, request: ComputeRequest) -> EngineResult {
        // For synchronous JNI calls, we need to handle async operations
        // This is a simplified version - real implementation would use a thread pool
        match request {
            ComputeRequest::Echo { message } => EngineResult::Success {
                data: serde_json::json!({ "echo": message }),
            },
            ComputeRequest::SetApiKey { api_key } => {
                // Store encrypted API key
                // In real implementation, this would update the scanner
                EngineResult::Success {
                    data: serde_json::json!({ "status": "api_key_set" }),
                }
            }
            ComputeRequest::ClearApiKey => EngineResult::Success {
                data: serde_json::json!({ "status": "api_key_cleared" }),
            },
            _ => EngineResult::Error {
                code: "NOT_IMPLEMENTED".to_string(),
                message: "Async operations not supported in sync JNI bridge".to_string(),
            },
        }
    }

    pub fn get_info(&self) -> EngineInfo {
        EngineInfo {
            name: self.config.as_ref().map(|c| c.name.clone()).unwrap_or_else(|| "MTSeaX Engine".to_string()),
            version: self.config.as_ref().map(|c| c.version.clone()).unwrap_or_else(|| "1.0.0".to_string()),
            status: if self.config.is_some() { "initialized" } else { "not_initialized" }.to_string(),
            api_key_configured: self.api_key_encrypted.is_some(),
            max_workers: self.config.as_ref().map(|c| c.max_workers).unwrap_or(4),
        }
    }
}

// Global engine state
static ENGINE_STATE: Lazy<Arc<Mutex<EngineState>>> = Lazy::new(|| Arc::new(Mutex::new(EngineState::new())));

/// Initialize engine from JNI
#[no_mangle]
pub extern "system" fn Java_com_mtseax_engine_MtseaxEngine_initialize(
    mut env: JNIEnv,
    _class: JClass,
    config_json: JString,
) -> jboolean {
    let config_str = match env.get_string(&config_json) {
        Ok(s) => s.into(),
        Err(_) => return 0,
    };

    let config: EngineConfig = match serde_json::from_str(&config_str) {
        Ok(c) => c,
        Err(_) => return 0,
    };

    let mut state = ENGINE_STATE.lock().unwrap();
    *state = EngineState::with_config(config);

    1
}

/// Compute request from JNI (synchronous - limited)
#[no_mangle]
pub extern "system" fn Java_com_mtseax_engine_MtseaxEngine_compute(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    let request_str = match env.get_string(&request_json) {
        Ok(s) => s.into(),
        Err(_) => return env.new_string(r#"{"status":"error","code":"INVALID_INPUT","message":"Invalid input"}"#).unwrap().into_raw(),
    };

    let request: ComputeRequest = match serde_json::from_str(&request_str) {
        Ok(r) => r,
        Err(_) => return env.new_string(r#"{"status":"error","code":"INVALID_JSON","message":"Invalid JSON"}"#).unwrap().into_raw(),
    };

    let state = ENGINE_STATE.lock().unwrap();
    let result = state.process_request(request);
    let result_json = serde_json::to_string(&result).unwrap_or_else(|_| r#"{"status":"error","code":"SERIALIZATION","message":"Serialization error"}"#.to_string());

    env.new_string(result_json).unwrap().into_raw()
}

/// Get engine info from JNI
#[no_mangle]
pub extern "system" fn Java_com_mtseax_engine_MtseaxEngine_getInfo(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let state = ENGINE_STATE.lock().unwrap();
    let info = state.get_info();
    let info_json = serde_json::to_string(&info).unwrap_or_else(|_| r#"{"status":"error"}"#.to_string());
    env.new_string(info_json).unwrap().into_raw()
}

/// Shutdown engine from JNI
#[no_mangle]
pub extern "system" fn Java_com_mtseax_engine_MtseaxEngine_shutdown(
    mut env: JNIEnv,
    _class: JClass,
) -> jboolean {
    let mut state = ENGINE_STATE.lock().unwrap();
    *state = EngineState::new();
    1
}

/// Free string returned by engine
#[no_mangle]
pub extern "system" fn Java_com_mtseax_engine_MtseaxEngine_freeString(
    mut env: JNIEnv,
    _class: JClass,
    ptr: jlong,
) {
    // In this simplified version, strings are managed by JNI
    // Real implementation would track allocated strings
    let _ = ptr;
}

// ============================================================================
// Async JNI Support (for future use with Kotlin coroutines)
// ============================================================================

/// Async operation handle
pub struct AsyncOperation {
    pub id: u64,
    pub future: Option<tokio::task::JoinHandle<EngineResult>>,
}

/// Async engine state for background operations
pub struct AsyncEngineState {
    operations: Arc<Mutex<HashMap<u64, AsyncOperation>>>,
    next_id: Arc<Mutex<u64>>,
}

impl AsyncEngineState {
    pub fn new() -> Self {
        Self {
            operations: Arc::new(Mutex::new(HashMap::new())),
            next_id: Arc::new(Mutex::new(1)),
        }
    }

    pub fn submit<F>(&self, future: F) -> u64
    where
        F: std::future::Future<Output = EngineResult> + Send + 'static,
    {
        let mut id_guard = self.next_id.lock().unwrap();
        let id = *id_guard;
        *id_guard += 1;
        drop(id_guard);

        let handle = tokio::spawn(future);
        let operation = AsyncOperation {
            id,
            future: Some(handle),
        };

        self.operations.lock().unwrap().insert(id, operation);
        id
    }

    pub async fn get_result(&self, id: u64) -> Option<EngineResult> {
        let mut ops = self.operations.lock().unwrap();
        if let Some(mut op) = ops.remove(&id) {
            if let Some(handle) = op.future.take() {
                return handle.await.ok();
            }
        }
        None
    }
}

use std::collections::HashMap;

// ============================================================================
// JNI Type Conversions
// ============================================================================

/// Convert JNI string to Rust String
pub fn jstring_to_string(env: &mut JNIEnv, jstr: JString) -> Result<String, jni::errors::Error> {
    env.get_string(&jstr).map(|s| s.into())
}

/// Convert Rust String to JNI string
pub fn string_to_jstring(env: &mut JNIEnv, s: String) -> Result<JString, jni::errors::Error> {
    env.new_string(s)
}

/// Convert Rust Result to JNI string
pub fn result_to_jstring(env: &mut JNIEnv, result: EngineResult) -> Result<JString, jni::errors::Error> {
    let json = serde_json::to_string(&result).unwrap_or_else(|_| r#"{"status":"error","code":"SERIALIZATION"}"#.to_string());
    env.new_string(json)
}

/// Convert EngineInfo to JNI string
pub fn info_to_jstring(env: &mut JNIEnv, info: EngineInfo) -> Result<JString, jni::errors::Error> {
    let json = serde_json::to_string(&info).unwrap_or_else(|_| r#"{"status":"error"}"#.to_string());
    env.new_string(json)
}

/// Convert ScanProgress to JNI string
pub fn progress_to_jstring(env: &mut JNIEnv, progress: ScanProgress) -> Result<JString, jni::errors::Error> {
    let json = serde_json::to_string(&progress).unwrap_or_else(|_| r#"{"phase":"Error"}"#.to_string());
    env.new_string(json)
}

/// Convert ScanResult to JNI string
pub fn scan_result_to_jstring(env: &mut JNIEnv, result: ScanResult) -> Result<JString, jni::errors::Error> {
    let json = serde_json::to_string(&result).unwrap_or_else(|_| r#"{"status":"error"}"#.to_string());
    env.new_string(json)
}

/// Convert Vec<InstalledApp> to JNI string
pub fn apps_to_jstring(env: &mut JNIEnv, apps: Vec<InstalledApp>) -> Result<JString, jni::errors::Error> {
    let json = serde_json::to_string(&apps).unwrap_or_else(|_| "[]".to_string());
    env.new_string(json)
}

// ============================================================================
// Kotlin Coroutine Support (suspend functions)
// ============================================================================

/// Start async file scan
#[no_mangle]
pub extern "system" fn Java_com_mtseax_engine_MtseaxEngine_scanFileAsync(
    mut env: JNIEnv,
    _class: JClass,
    file_path: JString,
    callback: JObject, // Kotlin callback interface
) -> jlong {
    let path = match jstring_to_string(&mut env, file_path) {
        Ok(s) => s,
        Err(_) => return 0,
    };

    // Get scanner from state
    let state = ENGINE_STATE.lock().unwrap();
    let scanner = match &state.scanner {
        Some(s) => s.clone(),
        None => return 0,
    };
    drop(state);

    // Submit async operation
    // In real implementation, this would use the AsyncEngineState
    // For now, return a dummy operation ID
    1
}

/// Start async URL scan
#[no_mangle]
pub extern "system" fn Java_com_mtseax_engine_MtseaxEngine_scanUrlAsync(
    mut env: JNIEnv,
    _class: JClass,
    url: JString,
    callback: JObject,
) -> jlong {
    let _url = match jstring_to_string(&mut env, url) {
        Ok(s) => s,
        Err(_) => return 0,
    };

    // Similar to scanFileAsync
    1
}

/// Get installed apps from Android
#[no_mangle]
pub extern "system" fn Java_com_mtseax_engine_MtseaxEngine_getInstalledApps(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    // This would be implemented on the Android side (Kotlin) and called via JNI
    // For now, return empty array
    env.new_string("[]").unwrap().into_raw()
}

/// Set API key from Android Keystore
#[no_mangle]
pub extern "system" fn Java_com_mtseax_engine_MtseaxEngine_setApiKeyFromKeystore(
    mut env: JNIEnv,
    _class: JClass,
    encrypted_key: JString,
) -> jboolean {
    let key_str = match jstring_to_string(&mut env, encrypted_key) {
        Ok(s) => s,
        Err(_) => return 0,
    };

    let mut state = ENGINE_STATE.lock().unwrap();
    state.api_key_encrypted = Some(key_str);

    // Update scanner with decrypted key
    if let Some(scanner) = &mut state.scanner {
        // In real implementation, decrypt using Android Keystore via JNI
        // For now, just mark as configured
    }

    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_engine_state() {
        let config = EngineConfig::default();
        let state = EngineState::with_config(config);
        assert!(state.config.is_some());
        assert!(state.scanner.is_some());

        let info = state.get_info();
        assert_eq!(info.name, "MTSeaX Engine");
        assert_eq!(info.status, "initialized");
    }

    #[test]
    fn test_process_echo() {
        let state = EngineState::new();
        let request = ComputeRequest::Echo { message: "hello".to_string() };
        let result = state.process_request(request);

        match result {
            EngineResult::Success { data } => {
                assert_eq!(data["echo"], "hello");
            }
            _ => panic!("Expected success"),
        }
    }
}
