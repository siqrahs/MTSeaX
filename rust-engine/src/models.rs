//! Data models for VirusTotal API and internal risk analysis

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use chrono::{DateTime, Utc};

// ============================================================================
// VirusTotal API Models (based on Veto project)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReportResponse {
    pub data: ReportData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportData {
    pub id: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub attributes: ReportAttributes,
    #[serde(default)]
    pub attributes_raw: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReportAttributes {
    #[serde(default)]
    pub last_analysis_stats: AnalysisStats,
    #[serde(default)]
    pub last_analysis_results: HashMap<String, EngineResult>,
    #[serde(default)]
    pub meaningful_name: String,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub magic: String,
    #[serde(default)]
    pub type_description: String,
    #[serde(default)]
    pub md5: String,
    #[serde(default)]
    pub sha1: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub ssdeep: String,
    #[serde(default)]
    pub tlsh: String,
    #[serde(default)]
    pub vhash: String,
    #[serde(default)]
    pub reputation: i64,
    #[serde(default)]
    pub total_votes: TotalVotes,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub first_submission_date: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_analysis_date: Option<DateTime<Utc>>,
    #[serde(default)]
    pub popular_threat_classification: Option<PopularThreatClassification>,
    #[serde(default)]
    pub sandbox_verdicts: Vec<SandboxVerdict>,
    #[serde(default)]
    pub crowdsourced_yara_results: Vec<CrowdsourcedYaraResult>,
    #[serde(default)]
    pub sigma_analysis_stats: HashMap<String, u32>,
    #[serde(default)]
    pub crowdsourced_ids_stats: HashMap<String, u32>,
    #[serde(default)]
    pub androguard: Option<AndroguardInfo>,
    #[serde(default)]
    pub signature_info: Option<SignatureInfo>,
    #[serde(default)]
    pub pe_info: Option<PeInfo>,
    #[serde(default)]
    pub exiftool: Option<ExiftoolInfo>,
    #[serde(default)]
    pub bundle_info: Option<BundleInfo>,
    // URL-specific fields
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub last_dns_records: Vec<DnsRecord>,
    #[serde(default)]
    pub last_dns_records_date: Option<DateTime<Utc>>,
    #[serde(default)]
    pub categories: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AnalysisStats {
    #[serde(default)]
    pub malicious: u32,
    #[serde(default)]
    pub suspicious: u32,
    #[serde(default)]
    pub harmless: u32,
    #[serde(default)]
    pub undetected: u32,
    #[serde(default)]
    pub timeout: u32,
    #[serde(default)]
    pub confirmed_timeout: u32,
    #[serde(default)]
    pub failure: u32,
    #[serde(default)]
    pub type_unsupported: u32,
}

impl AnalysisStats {
    pub fn total(&self) -> u32 {
        self.malicious + self.suspicious + self.harmless + self.undetected + self.timeout + self.confirmed_timeout + self.failure + self.type_unsupported
    }

    pub fn detection_ratio(&self) -> f32 {
        let total = self.total();
        if total == 0 { 0.0 } else { self.malicious as f32 / total as f32 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineResult {
    pub category: String,
    pub result: String,
    pub method: String,
    pub engine_name: String,
    #[serde(default)]
    pub engine_version: String,
    #[serde(default)]
    pub engine_update: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TotalVotes {
    #[serde(default)]
    pub harmless: u32,
    #[serde(default)]
    pub malicious: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PopularThreatClassification {
    #[serde(default)]
    pub suggested_threat_label: String,
    #[serde(default)]
    pub popular_threat_category: Vec<String>,
    #[serde(default)]
    pub popular_threat_name: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxVerdict {
    pub sandbox_name: String,
    pub category: String,
    pub confidence: u32,
    pub malware_classification: Vec<String>,
    #[serde(default)]
    pub malware_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrowdsourcedYaraResult {
    pub rule_name: String,
    pub author: String,
    pub source: String,
    #[serde(default)]
    pub strings_matched: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AndroguardInfo {
    #[serde(default)]
    pub package_name: String,
    #[serde(default)]
    pub version_name: String,
    #[serde(default)]
    pub version_code: u32,
    #[serde(default)]
    pub min_sdk_version: u32,
    #[serde(default)]
    pub target_sdk_version: u32,
    #[serde(default)]
    pub activities: Vec<String>,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub receivers: Vec<String>,
    #[serde(default)]
    pub providers: Vec<String>,
    #[serde(default)]
    pub libraries: Vec<String>,
    #[serde(default)]
    pub permissions: HashMap<String, String>,
    #[serde(default)]
    pub risk_indicator: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub certificate: Option<CertificateInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CertificateInfo {
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub serial_number: String,
    #[serde(default)]
    pub valid_from: String,
    #[serde(default)]
    pub valid_to: String,
    #[serde(default)]
    pub thumbprint_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SignatureInfo {
    #[serde(default)]
    pub signers: Vec<SignerInfo>,
    #[serde(default)]
    pub verified_signatures: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SignerInfo {
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub serial_number: String,
    #[serde(default)]
    pub valid_from: String,
    #[serde(default)]
    pub valid_to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PeInfo {
    #[serde(default)]
    pub imports: Vec<String>,
    #[serde(default)]
    pub exports: Vec<String>,
    #[serde(default)]
    pub sections: Vec<PeSection>,
    #[serde(default)]
    pub rich_header: Option<RichHeader>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PeSection {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub virtual_size: u32,
    #[serde(default)]
    pub raw_size: u32,
    #[serde(default)]
    pub entropy: f64,
    #[serde(default)]
    pub characteristics: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RichHeader {
    #[serde(default)]
    pub raw_data: String,
    #[serde(default)]
    pub comp_ids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExiftoolInfo {
    #[serde(default)]
    pub file_type: String,
    #[serde(default)]
    pub mime_type: String,
    #[serde(default)]
    pub metadata: HashMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BundleInfo {
    #[serde(default)]
    pub bundle_name: String,
    #[serde(default)]
    pub bundle_version: String,
    #[serde(default)]
    pub bundle_identifier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsRecord {
    #[serde(default)]
    pub type_: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub ttl: u32,
}

// Upload/Analysis responses
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadUrlResponse {
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileUploadResponse {
    pub data: UploadData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadData {
    #[serde(rename = "type")]
    pub type_: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResponse {
    pub data: AnalysisData,
    #[serde(default)]
    pub meta: Option<AnalysisMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisData {
    pub id: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub attributes: AnalysisAttributes,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AnalysisAttributes {
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub stats: Option<AnalysisStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AnalysisMeta {
    #[serde(rename = "url_info", default)]
    pub url_info: Option<UrlInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UrlInfo {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlSubmitResponse {
    pub data: UrlSubmitData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UrlSubmitData {
    pub id: String,
    #[serde(rename = "type", default = "default_analysis_type")]
    pub type_: String,
}

fn default_analysis_type() -> String {
    "analysis".to_string()
}

// Error response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirusTotalError {
    pub error: ErrorDetail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
}

// ============================================================================
// Internal Engine Models
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    pub name: String,
    pub version: String,
    pub max_workers: usize,
    pub virus_total_api_key: Option<String>,
    pub api_base_url: Option<String>,
    pub timeout_seconds: u64,
    pub max_file_size_mb: u64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            name: "MTSeaX Engine".to_string(),
            version: "1.0.0".to_string(),
            max_workers: 4,
            virus_total_api_key: None,
            api_base_url: Some("https://www.virustotal.com/api/v3".to_string()),
            timeout_seconds: 300,
            max_file_size_mb: 650,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "operation")]
pub enum ComputeRequest {
    #[serde(rename = "scan_file")]
    ScanFile { file_path: String, api_key: Option<String> },
    #[serde(rename = "scan_url")]
    ScanUrl { url: String, api_key: Option<String> },
    #[serde(rename = "scan_installed_apps")]
    ScanInstalledApps { api_key: Option<String>, package_names: Vec<String> },
    #[serde(rename = "get_report")]
    GetReport { hash: String, api_key: Option<String> },
    #[serde(rename = "get_url_report")]
    GetUrlReport { url_id: String, api_key: Option<String> },
    #[serde(rename = "analyze_risk")]
    AnalyzeRisk { report: FileReportResponse },
    #[serde(rename = "detect_variants")]
    DetectVariants { report: FileReportResponse },
    #[serde(rename = "set_api_key")]
    SetApiKey { api_key: String },
    #[serde(rename = "clear_api_key")]
    ClearApiKey,
    #[serde(rename = "echo")]
    Echo { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum EngineResult {
    #[serde(rename = "success")]
    Success { data: serde_json::Value },
    #[serde(rename = "progress")]
    Progress { phase: String, message: String, percent: Option<u8> },
    #[serde(rename = "error")]
    Error { code: String, message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineInfo {
    pub name: String,
    pub version: String,
    pub status: String,
    pub api_key_configured: bool,
    pub max_workers: usize,
}

// ============================================================================
// Risk Analysis Models
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Verdict {
    Malicious,
    Suspicious,
    Harmless,
    Undetected,
    Error,
}

impl Verdict {
    pub fn from_detection_ratio(ratio: f32, total: u32) -> Self {
        if total == 0 {
            return Verdict::Undetected;
        }
        if ratio >= 0.1 {
            Verdict::Malicious
        } else if ratio >= 0.02 {
            Verdict::Suspicious
        } else if ratio > 0.0 {
            Verdict::Harmless
        } else {
            Verdict::Undetected
        }
    }

    pub fn severity(&self) -> u8 {
        match self {
            Verdict::Malicious => 100,
            Verdict::Suspicious => 60,
            Verdict::Harmless => 20,
            Verdict::Undetected => 0,
            Verdict::Error => 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskScore {
    pub overall: u8,
    pub detection_ratio: f32,
    pub confidence: f32,
    pub verdict: Verdict,
    pub factors: Vec<RiskFactor>,
    pub breakdown: RiskBreakdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskFactor {
    pub category: RiskCategory,
    pub weight: f32,
    pub value: f32,
    pub contribution: f32,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum RiskCategory {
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
    NetworkIndicators,
    FileAnomalies,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskBreakdown {
    pub engine_detection: u8,
    pub threat_classification: u8,
    pub sandbox_behavior: u8,
    pub yara_matches: u8,
    pub sigma_matches: u8,
    pub community_votes: u8,
    pub reputation: u8,
    pub android_permissions: u8,
    pub certificate_trust: u8,
    pub code_obfuscation: u8,
    pub network_indicators: u8,
    pub file_anomalies: u8,
}

// ============================================================================
// Variant Detection Models
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantAnalysis {
    pub family: String,
    pub variant: String,
    pub confidence: f32,
    pub lineage: Vec<VariantNode>,
    pub similar_samples: Vec<SimilarSample>,
    pub yara_rules: Vec<String>,
    pub behavior_patterns: Vec<String>,
    pub threat_names: Vec<String>,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantNode {
    pub sha256: String,
    pub first_seen: DateTime<Utc>,
    pub threat_name: String,
    pub variant_label: String,
    pub detection_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimilarSample {
    pub sha256: String,
    pub similarity: f32,
    pub shared_yara: Vec<String>,
    pub shared_behavior: Vec<String>,
    pub common_threat_names: Vec<String>,
    pub first_submission: Option<DateTime<Utc>>,
}

// ============================================================================
// Scanner Models
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub phase: ScanPhase,
    pub message: String,
    pub percent: Option<u8>,
    pub current_file: Option<String>,
    pub files_scanned: u32,
    pub total_files: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ScanPhase {
    Idle,
    Preparing,
    Hashing,
    Uploading,
    Analyzing,
    Polling,
    FetchingReport,
    ComputingRisk,
    DetectingVariants,
    Completed,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub package_name: String,
    pub app_name: String,
    pub version_name: String,
    pub version_code: u32,
    pub apk_path: String,
    pub size: u64,
    pub flags: u32,
    pub installer_package_name: Option<String>,
}

// ============================================================================
// Helper trait for checking if report is populated
// ============================================================================

pub trait ReportExt {
    fn is_populated(&self) -> bool;
    fn get_verdict(&self) -> Verdict;
    fn get_detection_ratio(&self) -> f32;
}

impl ReportExt for FileReportResponse {
    fn is_populated(&self) -> bool {
        self.data.attributes.last_analysis_stats.total() > 0
    }

    fn get_verdict(&self) -> Verdict {
        let stats = &self.data.attributes.last_analysis_stats;
        Verdict::from_detection_ratio(stats.detection_ratio(), stats.total())
    }

    fn get_detection_ratio(&self) -> f32 {
        self.data.attributes.last_analysis_stats.detection_ratio()
    }
}
