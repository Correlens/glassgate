use serde::{Deserialize, Serialize};

pub const DEFAULT_APP_NAME: &str = env!("BRAND_APP_NAME");
pub const DEFAULT_SLUG: &str = env!("BRAND_SLUG");
pub const DEFAULT_CLI_ALIAS: &str = env!("BRAND_CLI_ALIAS");
pub const DEFAULT_ENV_PREFIX: &str = env!("BRAND_ENV_PREFIX");
pub const DEFAULT_NFT_TABLE: &str = env!("BRAND_NFT_TABLE");
pub const DEFAULT_CA_ORG: &str = env!("BRAND_CA_ORG");
pub const DEFAULT_TAGLINE: &str = env!("BRAND_TAGLINE");
pub const DEFAULT_REPOSITORY: &str = env!("BRAND_REPOSITORY");

pub const APP_VERSION: &str = env!("APP_VERSION");
pub const APP_GIT_HASH: &str = env!("APP_GIT_HASH");
pub const APP_BUILD_DATE: &str = env!("APP_BUILD_DATE");
pub const CHANGELOG_MD: &str = include_str!("../CHANGELOG.md");
pub const README_MD: &str = include_str!("../README.md");
pub const SKILL_MD: &str = include_str!("../skills/glasstap.md");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Brand {
    pub app_name: String,
    pub slug: String,
    pub cli_alias: String,
    pub env_prefix: String,
    pub nft_table: String,
    pub ca_org: String,
    pub tagline: String,
    pub repository: String,
}

impl Default for Brand {
    fn default() -> Self {
        let prefix = DEFAULT_ENV_PREFIX;
        let env_or = |suffix: &str, fallback: &str| {
            env_var_with_prefix(prefix, suffix).unwrap_or_else(|| fallback.to_string())
        };
        Self {
            app_name: env_or("APP_NAME", DEFAULT_APP_NAME),
            slug: env_or("SLUG", DEFAULT_SLUG),
            cli_alias: env_or("CLI_ALIAS", DEFAULT_CLI_ALIAS),
            env_prefix: prefix.to_string(),
            nft_table: env_or("NFT_TABLE", DEFAULT_NFT_TABLE),
            ca_org: env_or("CA_ORG", DEFAULT_CA_ORG),
            tagline: env_or("TAGLINE", DEFAULT_TAGLINE),
            repository: env_or("REPOSITORY", DEFAULT_REPOSITORY),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BuildInfo {
    pub version: String,
    pub git_hash: String,
    pub build_date: String,
    pub rust_target: String,
    pub brand: Brand,
}

impl BuildInfo {
    pub fn current(brand: Brand) -> Self {
        Self {
            version: APP_VERSION.to_string(),
            git_hash: APP_GIT_HASH.to_string(),
            build_date: APP_BUILD_DATE.to_string(),
            rust_target: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            brand,
        }
    }
}

pub fn render_banner(brand: &Brand, runtime_label: Option<&str>, color: bool) -> String {
    let (c_accent, c_dim, c_bold, c_reset) = if color {
        ("\x1b[38;5;39m", "\x1b[90m", "\x1b[1m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };
    let title = pad_right(
        &format!("{} v{} ({})", brand.app_name, APP_VERSION, APP_GIT_HASH),
        55,
    );
    let tagline = pad_right(&brand.tagline, 55);
    let ctx_line = runtime_label
        .map(|l| format!("  {c_dim}│{c_reset}  Context : {l}\n"))
        .unwrap_or_default();
    format!(
        "{c_accent}  ╔══════════════════════════════════════════════════════════════╗{c_reset}\n\
{c_accent}  ║{c_reset}  {c_accent}[◈]{c_reset} {c_bold}{title}{c_reset} {c_accent}║{c_reset}\n\
{c_accent}  ║{c_reset}      {c_dim}{tagline}{c_reset} {c_accent}║{c_reset}\n\
{c_accent}  ╚══════════════════════════════════════════════════════════════╝{c_reset}\n\
{ctx_line}"
    )
}

fn pad_right(s: &str, width: usize) -> String {
    let mut chars: Vec<char> = s.chars().collect();
    if chars.len() > width {
        chars.truncate(width.saturating_sub(1));
        chars.push('…');
    }
    while chars.len() < width {
        chars.push(' ');
    }
    chars.into_iter().collect()
}

pub fn env_var_with_prefix(prefix: &str, suffix: &str) -> Option<String> {
    let key = format!("{prefix}_{suffix}");
    std::env::var(&key)
        .ok()
        .filter(|v| !v.trim().is_empty())
}

pub fn env_var(suffix: &str) -> Option<String> {
    env_var_with_prefix(DEFAULT_ENV_PREFIX, suffix)
}
