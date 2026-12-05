pub const BN254_ADVISORY_DATE: &str = "2026-12-06";

pub const STARTUP_ADVISORY_BANNER: &[&str] = &[
    "SECURITY NOTICE (Ethereum Foundation BN254 Advisory, 2026-12-06):",
    "BN254 must be treated as cryptographically insecure; users are advised to withdraw existing Classic deposits.",
    "This client is strictly withdraw-only. Never enter your note or sign eth_decrypt on third-party recovery pages.",
];

pub fn format_startup_banner() -> String {
    STARTUP_ADVISORY_BANNER.join("\n")
}
