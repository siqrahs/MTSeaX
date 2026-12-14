//! Variant Detection Engine

use crate::models::*;
use std::collections::{HashMap, HashSet};
use chrono::Utc;

pub struct VariantDetector {
    // In a real implementation, this would connect to a variant database
    // For now, we use heuristics based on the report data
}

impl VariantDetector {
    pub fn new() -> Self {
        Self
    }

    /// Detect malware variant from a VirusTotal report
    pub fn detect(&self, report: &FileReportResponse) -> VariantAnalysis {
        let mut family = String::new();
        let mut variant = String::new();
        let mut confidence: f32 = 0.0;
        let mut threat_names = Vec::new();
        let mut yara_rules = Vec::new();
        let mut behavior_patterns = Vec::new();

        // Extract threat names from popular threat classification
        if let Some(classification) = &report.data.attributes.popular_threat_classification {
            if !classification.suggested_threat_label.is_empty() {
                threat_names.push(classification.suggested_threat_label.clone());
            }
            threat_names.extend(classification.popular_threat_name.clone());
            // Extract family from category
            for cat in &classification.popular_threat_category {
                if family.is_empty() && self.is_malware_family(cat) {
                    family = cat.clone();
                }
            }
        }

        // Extract from engine results
        for (engine, result) in &report.data.attributes.last_analysis_results {
            if result.category == "malicious" && !result.result.is_empty() {
                threat_names.push(format!("{}: {}", engine, result.result));
                // Try to extract family from result
                if family.is_empty() {
                    if let Some(f) = self.extract_family(&result.result) {
                        family = f;
                    }
                }
            }
        }

        // Extract YARA rules
        for yara in &report.data.attributes.crowdsourced_yara_results {
            yara_rules.push(yara.rule_name.clone());
            // YARA rule names often contain family info
            if family.is_empty() {
                if let Some(f) = self.extract_family(&yara.rule_name) {
                    family = f;
                }
            }
        }

        // Extract sandbox behaviors
        for verdict in &report.data.attributes.sandbox_verdicts {
            for classification in &verdict.malware_classification {
                behavior_patterns.push(classification.clone());
                if family.is_empty() {
                    if let Some(f) = self.extract_family(classification) {
                        family = f;
                    }
                }
            }
            behavior_patterns.extend(verdict.malware_names.clone());
        }

        // Determine variant from threat names
        if threat_names.is_empty() {
            family = "Unknown".to_string();
            variant = "Unknown".to_string();
            confidence = 0.0;
        } else {
            // Use the most specific threat name as variant
            variant = self.select_variant(&threat_names);
            if family == "Unknown" || family.is_empty() {
                family = self.extract_family(&variant).unwrap_or_else(|| "Generic".to_string());
            }
            confidence = self.calculate_confidence(&threat_names, &yara_rules, &behavior_patterns);
        }

        // Build lineage (simplified - in reality would query a database)
        let lineage = self.build_lineage(&family, &variant, report);

        // Find similar samples (simplified)
        let similar_samples = self.find_similar_samples(report, &yara_rules, &behavior_patterns);

        // Get first/last seen dates
        let first_seen = report.data.attributes.first_submission_date;
        let last_seen = report.data.attributes.last_analysis_date;

        VariantAnalysis {
            family,
            variant,
            confidence,
            lineage,
            similar_samples,
            yara_rules,
            behavior_patterns,
            threat_names,
            first_seen,
            last_seen,
        }
    }

    fn is_malware_family(&self, category: &str) -> bool {
        let families = [
            "trojan", "ransomware", "spyware", "adware", "rootkit", "backdoor",
            "bot", "worm", "virus", "dropper", "downloader", "loader",
            "injector", "keylogger", "stealer", "banker", "miner",
            "rat", "apt", "exploit", "packer", "crypter",
        ];
        let lower = category.to_lowercase();
        families.iter().any(|f| lower.contains(f))
    }

    fn extract_family(&self, name: &str) -> Option<String> {
        let name_lower = name.to_lowercase();

        // Common malware families
        let families = [
            ("emotet", "Emotet"),
            ("trickbot", "TrickBot"),
            ("ryuk", "Ryuk"),
            ("conti", "Conti"),
            ("lockbit", "LockBit"),
            ("blackcat", "BlackCat"),
            ("alphv", "ALPHV"),
            ("revil", "REvil"),
            ("sodinokibi", "Sodinokibi"),
            ("maze", "Maze"),
            ("egregor", "Egregor"),
            ("dopplepaymer", "DopplePaymer"),
            ("netwalker", "NetWalker"),
            ("babuk", "Babuk"),
            ("avaddon", "Avaddon"),
            ("darkside", "DarkSide"),
            ("hello kitty", "HelloKitty"),
            ("hive", "Hive"),
            ("blackbyte", "BlackByte"),
            ("vice society", "Vice Society"),
            ("royal", "Royal"),
            ("play", "Play"),
            ("qilin", "Qilin"),
            ("trigona", "Trigona"),
            ("losttrust", "LostTrust"),
            ("rhysida", "Rhysida"),
            ("8base", "8Base"),
            ("medusa", "Medusa"),
            ("akira", "Akira"),
            ("bianlian", "BianLian"),
            ("clop", "Cl0p"),
            ("lockbit3", "LockBit 3.0"),
            ("blackbasta", "Black Basta"),
            ("royal", "Royal"),
            ("play", "Play"),
            ("qilin", "Qilin"),
            ("trigona", "Trigona"),
            ("losttrust", "LostTrust"),
            ("rhysida", "Rhysida"),
            ("8base", "8Base"),
            ("medusa", "Medusa"),
            ("akira", "Akira"),
            ("bianlian", "BianLian"),
            ("clop", "Cl0p"),
            ("lockbit3", "LockBit 3.0"),
            ("blackbasta", "Black Basta"),
            // Android families
            ("joker", "Joker"),
            ("android/trojan", "Android Trojan"),
            ("android/spyware", "Android Spyware"),
            ("android/adware", "Android Adware"),
            ("android/banker", "Android Banker"),
            ("android/ransomware", "Android Ransomware"),
            ("androgent", "Androgent"),
            ("anubis", "Anubis"),
            ("cerberus", "Cerberus"),
            ("eventbot", "EventBot"),
            ("fluBot", "FluBot"),
            ("teabot", "TeaBot"),
            ("xenomorph", "Xenomorph"),
            ("hook", "Hook"),
            ("erase", "Erase"),
            ("mammoth", "Mammoth"),
            ("vultur", "Vultur"),
            ("sharkbot", "SharkBot"),
            ("octo", "Octo"),
            ("hydra", "Hydra"),
            ("alien", "Alien"),
            ("brazking", "BrazKing"),
            ("blackrock", "BlackRock"),
            ("mobisec", "MobiSec"),
            ("drinker", "Drinker"),
            ("pandora", "Pandora"),
            ("golddigger", "GoldDigger"),
            ("golfo", "Golfo"),
            ("nexus", "Nexus"),
            ("goatrat", "GoatRAT"),
            ("spymax", "SpyMax"),
            ("androspy", "AndroSpy"),
            ("spynote", "SpyNote"),
            ("dendroid", "Dendroid"),
            ("androRAT", "AndroRAT"),
            ("ahmyth", "AhMyth"),
            ("crazymonkey", "CrazyMonkey"),
            ("triout", "Triout"),
            ("exobot", "ExoBot"),
            ("maracher", "Maracher"),
            ("mobistealth", "MobiStealth"),
            ("flexispy", "FlexiSpy"),
            ("mspy", "mSpy"),
            ("hoverwatch", "Hoverwatch"),
            ("spybubble", "SpyBubble"),
            ("highster", "Highster"),
            ("xnspy", "Xnspy"),
            ("cocospy", "Cocospy"),
            ("spyzie", "Spyzie"),
            ("thetruthspy", "TheTruthSpy"),
            ("guestspy", "GuestSpy"),
            ("mobiletracker", "MobileTracker"),
            ("spyhuman", "SpyHuman"),
            ("phonespector", "PhoneSpector"),
            ("autoforward", "AutoForward"),
            ("easyspy", "EasySpy"),
            ("mobispy", "MobiSpy"),
            ("spytomobile", "SpyToMobile"),
            ("cellphonespy", "CellPhoneSpy"),
            ("exactspy", "ExactSpy"),
            ("spymaster", "SpyMaster"),
            ("spygenie", "SpyGenie"),
            ("spybubblepro", "SpyBubblePro"),
            ("spydirect", "SpyDirect"),
            ("spynow", "SpyNow"),
            ("spymobile", "SpyMobile"),
            ("spytrack", "SpyTrack"),
            ("spymonitor", "SpyMonitor"),
            ("spylog", "SpyLog"),
            ("spycamera", "SpyCamera"),
            ("spyaudio", "SpyAudio"),
            ("spylocation", "SpyLocation"),
            ("spymessages", "SpyMessages"),
            ("spycalls", "SpyCalls"),
            ("spycontacts", "SpyContacts"),
            ("spybrowser", "SpyBrowser"),
            ("spycalendar", "SpyCalendar"),
            ("spyemail", "SpyEmail"),
            ("spywhatsapp", "SpyWhatsApp"),
            ("spyfacebook", "SpyFacebook"),
            ("spyinstagram", "SpyInstagram"),
            ("spysnapchat", "SpySnapchat"),
            ("spytiktok", "SpyTikTok"),
            ("spytelegram", "SpyTelegram"),
            ("spysignal", "SpySignal"),
            ("spyviber", "SpyViber"),
            ("spywechat", "SpyWeChat"),
            ("spyline", "SpyLine"),
            ("spykakao", "SpyKakao"),
            ("spymessenger", "SpyMessenger"),
            ("spyskype", "SpySkype"),
            ("spydiscord", "SpyDiscord"),
            ("spyteams", "SpyTeams"),
            ("spyzoom", "SpyZoom"),
            ("spygotomeeting", "SpyGoToMeeting"),
            ("spywebex", "SpyWebex"),
            ("spyslack", "SpySlack"),
            ("spygmail", "SpyGmail"),
            ("spyoutlook", "SpyOutlook"),
            ("spyyahoo", "SpyYahoo"),
            ("spyahoo", "SpyYahoo"),
            ("spyicloud", "SpyiCloud"),
            ("spydropbox", "SpyDropbox"),
            ("spydrive", "SpyDrive"),
            ("spyonedrive", "SpyOneDrive"),
            ("spybox", "SpyBox"),
            ("spygdrive", "SpyGDrive"),
            ("spygphotos", "SpyGPhotos"),
            ("spygcontacts", "SpyGContacts"),
            ("spygcalendar", "SpyGCalendar"),
            ("spygmail", "SpyGmail"),
            ("spygdrive", "SpyGDrive"),
            ("spygphotos", "SpyGPhotos"),
            ("spygcontacts", "SpyGContacts"),
            ("spygcalendar", "SpyGCalendar"),
        ];

        for (keyword, family) in families {
            if name_lower.contains(keyword) {
                return Some(family.to_string());
            }
        }

        // Try to extract from generic patterns
        if name_lower.contains("trojan") {
            if name_lower.contains("banker") { return Some("Banking Trojan".to_string()); }
            if name_lower.contains("dropper") { return Some("Dropper".to_string()); }
            if name_lower.contains("downloader") { return Some("Downloader".to_string()); }
            if name_lower.contains("injector") { return Some("Injector".to_string()); }
            if name_lower.contains("clicker") { return Some("Clicker".to_string()); }
            if name_lower.contains("keylogger") { return Some("Keylogger".to_string()); }
            if name_lower.contains("stealer") { return Some("Stealer".to_string()); }
            if name_lower.contains("spy") { return Some("Spyware".to_string()); }
            return Some("Trojan".to_string());
        }
        if name_lower.contains("ransom") { return Some("Ransomware".to_string()); }
        if name_lower.contains("adware") { return Some("Adware".to_string()); }
        if name_lower.contains("spyware") { return Some("Spyware".to_string()); }
        if name_lower.contains("rootkit") { return Some("Rootkit".to_string()); }
        if name_lower.contains("backdoor") { return Some("Backdoor".to_string()); }
        if name_lower.contains("botnet") || name_lower.contains("bot") { return Some("Botnet".to_string()); }
        if name_lower.contains("worm") { return Some("Worm".to_string()); }
        if name_lower.contains("virus") { return Some("Virus".to_string()); }
        if name_lower.contains("packer") || name_lower.contains("crypt") { return Some("Packer/Crypter".to_string()); }

        None
    }

    fn select_variant(&self, threat_names: &[String]) -> String {
        // Prefer more specific names (longer, more detailed)
        threat_names.iter()
            .max_by_key(|name| name.len())
            .cloned()
            .unwrap_or_else(|| "Unknown".to_string())
    }

    fn calculate_confidence(&self, threat_names: &[String], yara_rules: &[String], behaviors: &[String]) -> f32 {
        let mut confidence: f32 = 0.0;

        // Multiple engines agreeing
        if threat_names.len() >= 5 {
            confidence += 0.3;
        } else if threat_names.len() >= 2 {
            confidence += 0.15;
        } else if threat_names.len() == 1 {
            confidence += 0.05;
        }

        // YARA rules matching known families
        if !yara_rules.is_empty() {
            confidence += 0.25;
        }

        // Sandbox behaviors
        if !behaviors.is_empty() {
            confidence += 0.2;
        }

        // Threat name specificity
        let has_specific = threat_names.iter().any(|n| n.contains('.') || n.contains('/') || n.len() > 20);
        if has_specific {
            confidence += 0.2;
        }

        confidence.min(1.0)
    }

    fn build_lineage(&self, family: &str, variant: &str, report: &FileReportResponse) -> Vec<VariantNode> {
        let mut lineage = Vec::new();

        // Add current sample
        lineage.push(VariantNode {
            sha256: report.data.id.clone(),
            first_seen: report.data.attributes.first_submission_date.unwrap_or_else(|| Utc::now()),
            threat_name: variant.to_string(),
            variant_label: variant.to_string(),
            detection_count: report.data.attributes.last_analysis_stats.malicious,
        });

        // In a real implementation, this would query a database for historical variants
        // For now, we create a placeholder lineage based on family
        if family != "Unknown" && family != "Generic" {
            // Add some historical nodes (mock data)
            let base_date = report.data.attributes.first_submission_date.unwrap_or_else(|| Utc::now());
            for i in 1..=3 {
                lineage.push(VariantNode {
                    sha256: format!("historical_{}_{}", family.to_lowercase(), i),
                    first_seen: base_date - chrono::Duration::days(i as i64 * 30),
                    threat_name: format!("{}.v{}", family, i),
                    variant_label: format!("v{}", i),
                    detection_count: 10 + i * 5,
                });
            }
        }

        lineage
    }

    fn find_similar_samples(&self, report: &FileReportResponse, yara_rules: &[String], behaviors: &[String]) -> Vec<SimilarSample> {
        let mut similar = Vec::new();

        // In a real implementation, this would query a database
        // For now, generate mock similar samples based on shared indicators
        if !yara_rules.is_empty() {
            similar.push(SimilarSample {
                sha256: "similar_sample_1".to_string(),
                similarity: 0.85,
                shared_yara: yara_rules.iter().take(3).cloned().collect(),
                shared_behavior: behaviors.iter().take(2).cloned().collect(),
                common_threat_names: report.data.attributes.popular_threat_classification.as_ref()
                    .map(|c| c.popular_threat_name.clone())
                    .unwrap_or_default(),
                first_submission: report.data.attributes.first_submission_date,
            });
        }

        if !behaviors.is_empty() {
            similar.push(SimilarSample {
                sha256: "similar_sample_2".to_string(),
                similarity: 0.72,
                shared_yara: vec![],
                shared_behavior: behaviors.iter().take(3).cloned().collect(),
                common_threat_names: vec![],
                first_submission: None,
            });
        }

        similar
    }
}
