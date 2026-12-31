use serde::Deserialize;
use std::fs;
use std::process::Command;

#[derive(Deserialize)]
struct BrandFile {
    app_name: String,
    slug: String,
    cli_alias: String,
    env_prefix: String,
    nft_table: String,
    ca_org: String,
    tagline: String,
    repository: String,
}

fn main() {
    println!("cargo:rerun-if-changed=brand.toml");
    println!("cargo:rerun-if-changed=VERSION");
    println!("cargo:rerun-if-changed=CHANGELOG.md");
    println!("cargo:rerun-if-changed=assets/static");
    println!("cargo:rerun-if-changed=assets/schemas");
    println!("cargo:rerun-if-changed=templates/egress");
    println!("cargo:rerun-if-changed=dissectors");
    println!("cargo:rerun-if-changed=plugins");
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs/heads");

    let brand_raw = fs::read_to_string("brand.toml").expect("brand.toml must exist");
    let brand: BrandFile = toml::from_str(&brand_raw).expect("brand.toml must be valid TOML");

    println!("cargo:rustc-env=BRAND_APP_NAME={}", brand.app_name);
    println!("cargo:rustc-env=BRAND_SLUG={}", brand.slug);
    println!("cargo:rustc-env=BRAND_CLI_ALIAS={}", brand.cli_alias);
    println!("cargo:rustc-env=BRAND_ENV_PREFIX={}", brand.env_prefix);
    println!("cargo:rustc-env=BRAND_NFT_TABLE={}", brand.nft_table);
    println!("cargo:rustc-env=BRAND_CA_ORG={}", brand.ca_org);
    println!("cargo:rustc-env=BRAND_TAGLINE={}", brand.tagline);
    println!("cargo:rustc-env=BRAND_REPOSITORY={}", brand.repository);

    let version = fs::read_to_string("VERSION")
        .unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string())
        .trim()
        .to_string();
    println!("cargo:rustc-env=APP_VERSION={}", version);

    println!("cargo:rerun-if-env-changed=GLASSTAP_BUILD_COMMIT");
    let git_hash = std::env::var("GLASSTAP_BUILD_COMMIT")
        .ok()
        .filter(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .or_else(|| Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
            } else {
                None
            }
        })
        .filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "dev".to_string());
    println!("cargo:rustc-env=APP_GIT_HASH={}", git_hash);

    let build_date = Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .ok()
        .and_then(|o| {
            if o.status.success() {
                Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=APP_BUILD_DATE={}", build_date);
}
