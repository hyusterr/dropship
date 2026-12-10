use std::path::PathBuf;

use crate::dropship::{BINARY_NAME, UPDATE_URI};

#[derive(Debug)]
pub enum UpdateInfo {
    NoUpdate,
    UpdateAvailable(AvailableUpdate),
}

// NOTE (security hardening) only NotActive is ever used in this fork. the other
// states are kept so the ui code stays close to the original project
#[allow(dead_code)]
#[derive(Default)]
pub enum UpdatingStatus {
    #[default]
    NotActive,
    Downloading,
    Installed,
    Failed(String),
}

#[derive(Debug)]
pub struct AvailableUpdate {
    pub version: semver::Version,
    pub description: String,
    pub binary: AssetMetadata,
}

#[derive(Debug, serde::Deserialize)]
pub struct AssetMetadata {
    pub size: u64,
    pub download_count: u64,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

pub async fn check_for_update() -> Result<UpdateInfo, String> {
    let client = reqwest::Client::builder()
        .user_agent("dropship-update")
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .get(UPDATE_URI)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json::<serde_json::Value>()
        .await
        .map_err(|e| e.to_string())?;

    let tag = resp["tag_name"]
        .as_str()
        .ok_or("no tag in release")?
        .trim_start_matches("v");

    let remote_version = semver::Version::parse(tag).map_err(|e| e.to_string())?;

    let installed_version =
        semver::Version::parse(env!("CARGO_PKG_VERSION")).map_err(|e| e.to_string())?;

    if remote_version > installed_version {
        let assets = resp["assets"]
            .as_array()
            .ok_or("no assets found in version")?;

        // let (download_uri, size, download_count) = {
        //     let remote_executable = assets
        //         .into_iter()
        //         .find(|a| a["name"].as_str() == Some(BINARY_NAME))
        //         .ok_or("didn't find remote binary in version assets")?;

        //     let download_uri = remote_executable["browser_download_url"]
        //         .as_str()
        //         .ok_or("no version download url in github api")?
        //         .to_string();

        //     let size = remote_executable["size"].as_u64().unwrap_or_default();

        //     let download_count = remote_executable["download_count"]
        //         .as_u64()
        //         .unwrap_or_default();

        //     let updated_at = remote_executable["updated_at"].as_str().ok

        //     (download_uri, size, download_count)
        // };

        let binary = {
            let remote_executable = assets
                .into_iter()
                .find(|a| a["name"].as_str() == Some(BINARY_NAME))
                .ok_or("didn't find remote binary in version assets")?;

            // REVIEW clone
            serde_json::from_value::<AssetMetadata>(remote_executable.clone())
        }
        .map_err(|e| e.to_string())?;

        let description = resp["body"]
            .as_str()
            .ok_or("no version description in github api")?
            .to_string()
            .replace("\n- ", "\n• ");

        Ok(UpdateInfo::UpdateAvailable(AvailableUpdate {
            version: remote_version,
            description,
            binary,
        }))
    } else {
        Ok(UpdateInfo::NoUpdate)
    }
}

pub fn installed_binary_path() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| e.to_string())
}
pub fn graveyard_binary_path() -> Result<PathBuf, String> {
    Ok(installed_binary_path()?.with_added_extension("deleteme"))
}
pub fn downloading_binary_path() -> Result<PathBuf, String> {
    Ok(installed_binary_path()?.with_added_extension("part"))
}

// NOTE (security hardening) the in-app updater was removed in this fork.
//
// it downloaded an executable from the network and replaced the running one,
// which is then started with administrator rights. nothing verified that file
// independently of the account that published it, so a compromised release
// would have meant code execution as administrator.
//
// a new upstream version is still announced in the app, with a link to the
// release page. review the changes and build the new version yourself.
