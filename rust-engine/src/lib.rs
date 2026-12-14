use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use lazy_static::lazy_static;
use std::os::raw::c_char;
use std::ffi::{CStr, CString};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct EngineConfig {
    pub name: String,
    pub version: String,
    pub max_workers: usize,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct EngineResult {
    pub success: bool,
    pub message: String,
    pub data: Option<serde_json::Value>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ComputeRequest {
    pub operation: String,
    pub params: serde_json::Value,
}

lazy_static! {
    static ref ENGINE_STATE: Arc<Mutex<Option<EngineConfig>>> = Arc::new(Mutex::new(None));
}

fn cstr_to_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr).to_str().ok().map(|s| s.to_string()) }
}

fn string_to_cstr(s: String) -> *mut c_char {
    CString::new(s).unwrap().into_raw()
}

#[no_mangle]
pub extern "C" fn mtseax_initialize(config_json: *const c_char) -> bool {
    let config_str = match cstr_to_string(config_json) {
        Some(s) => s,
        None => return false,
    };

    let config: EngineConfig = match serde_json::from_str(&config_str) {
        Ok(c) => c,
        Err(_) => return false,
    };

    let mut state = ENGINE_STATE.lock().unwrap();
    *state = Some(config);

    true
}

#[no_mangle]
pub extern "C" fn mtseax_compute(request_json: *const c_char) -> *mut c_char {
    let request_str = match cstr_to_string(request_json) {
        Some(s) => s,
        None => return string_to_cstr(r#"{"success":false,"message":"Invalid input"}"#.to_string()),
    };

    let request: ComputeRequest = match serde_json::from_str(&request_str) {
        Ok(r) => r,
        Err(_) => return string_to_cstr(r#"{"success":false,"message":"Invalid JSON"}"#.to_string()),
    };

    let state = ENGINE_STATE.lock().unwrap();
    let config = match state.as_ref() {
        Some(c) => c,
        None => return string_to_cstr(r#"{"success":false,"message":"Engine not initialized"}"#.to_string()),
    };

    let result = process_request(&request, config);
    let result_json = serde_json::to_string(&result).unwrap_or_else(|_| r#"{"success":false,"message":"Serialization error"}"#.to_string());

    string_to_cstr(result_json)
}

#[no_mangle]
pub extern "C" fn mtseax_get_info() -> *mut c_char {
    let state = ENGINE_STATE.lock().unwrap();
    let info = match state.as_ref() {
        Some(config) => serde_json::json!({
            "name": config.name,
            "version": config.version,
            "max_workers": config.max_workers,
            "status": "initialized"
        }),
        None => serde_json::json!({
            "status": "not_initialized"
        }),
    };

    let info_json = info.to_string();
    string_to_cstr(info_json)
}

#[no_mangle]
pub extern "C" fn mtseax_shutdown() -> bool {
    let mut state = ENGINE_STATE.lock().unwrap();
    *state = None;
    true
}

#[no_mangle]
pub extern "C" fn mtseax_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe { drop(CString::from_raw(ptr)); }
    }
}

fn process_request(request: &ComputeRequest, config: &EngineConfig) -> EngineResult {
    match request.operation.as_str() {
        "add" => {
            let a = request.params.get("a").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let b = request.params.get("b").and_then(|v| v.as_f64()).unwrap_or(0.0);
            EngineResult {
                success: true,
                message: "Addition completed".to_string(),
                data: Some(serde_json::json!({ "result": a + b })),
            }
        }
        "multiply" => {
            let a = request.params.get("a").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let b = request.params.get("b").and_then(|v| v.as_f64()).unwrap_or(0.0);
            EngineResult {
                success: true,
                message: "Multiplication completed".to_string(),
                data: Some(serde_json::json!({ "result": a * b })),
            }
        }
        "fibonacci" => {
            let n = request.params.get("n").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let result = fibonacci(n);
            EngineResult {
                success: true,
                message: "Fibonacci computed".to_string(),
                data: Some(serde_json::json!({ "result": result })),
            }
        }
        "echo" => {
            let msg = request.params.get("message").and_then(|v| v.as_str()).unwrap_or("");
            EngineResult {
                success: true,
                message: "Echo completed".to_string(),
                data: Some(serde_json::json!({ "echo": msg })),
            }
        }
        _ => EngineResult {
            success: false,
            message: format!("Unknown operation: {}", request.operation),
            data: None,
        },
    }
}

fn fibonacci(n: usize) -> u64 {
    if n <= 1 { return n as u64; }
    let mut a = 0u64;
    let mut b = 1u64;
    for _ in 2..=n {
        let c = a.saturating_add(b);
        a = b;
        b = c;
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fibonacci() {
        assert_eq!(fibonacci(0), 0);
        assert_eq!(fibonacci(1), 1);
        assert_eq!(fibonacci(10), 55);
    }

    #[test]
    fn test_process_request() {
        let config = EngineConfig {
            name: "Test".to_string(),
            version: "1.0".to_string(),
            max_workers: 4,
        };
        let req = ComputeRequest {
            operation: "add".to_string(),
            params: serde_json::json!({ "a": 2.0, "b": 3.0 }),
        };
        let result = process_request(&req, &config);
        assert!(result.success);
        assert_eq!(result.data.unwrap()["result"], 5.0);
    }
}
