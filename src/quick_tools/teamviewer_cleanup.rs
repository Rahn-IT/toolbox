//! Remove TeamViewer uninstall remnants and application-specific Windows settings.

use std::{fs, io, path::Path};

pub const TITLE: &str = "TeamViewer Cleanup";

const REGISTRY: &[&str] = &[
    r"HKCU\SOFTWARE\TeamViewer",
    r"HKLM\SOFTWARE\TeamViewer",
    r"HKLM\SOFTWARE\Wow6432Node\TeamViewer",
    r"HKLM\SOFTWARE\TVInstallTemp",
    r"HKLM\SOFTWARE\WOW6432Node\TVInstallTemp",
];

const WINDOWS_SETTINGS: &[&str] = &[
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone\NonPackaged",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam\NonPackaged",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings",
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup",
];

const AUDIO: &str =
    r"HKCU\Software\Microsoft\Internet Explorer\LowRegistry\Audio\PolicyConfig\PropertyStore";

const FOLDERS: &[(&str, &str)] = &[
    ("APPDATA", "TeamViewer"),
    ("LOCALAPPDATA", "TeamViewer"),
    ("LOCALAPPDATA", r"Temp\TeamViewer"),
    ("ProgramW6432", "TeamViewer"),
    ("ProgramFiles(x86)", "TeamViewer"),
];

pub fn new() -> crate::OpenedModule {
    super::ready(
        TITLE,
        "Uninstall TeamViewer with Remove settings first. This deletes leftover TeamViewer folders, logs and registry settings for this user and the machine. Restart Windows afterwards.",
        "Clean up TeamViewer",
        run,
    )
}

fn run() -> Result<String, String> {
    let mut lines = Vec::new();
    let mut failed = 0;
    let mut record = |label: String, result: Result<&str, String>| match result {
        Ok(status) => lines.push(format!("{label}: {status}")),
        Err(error) => {
            failed += 1;
            lines.push(format!("{label}: not deleted: {error}"));
        }
    };

    for &(variable, relative) in FOLDERS {
        // ProgramW6432 is absent on 32-bit Windows.
        let value = std::env::var_os(variable).or_else(|| {
            (variable == "ProgramW6432")
                .then(|| std::env::var_os("ProgramFiles"))
                .flatten()
        });
        let Some(value) = value else {
            if variable == "ProgramFiles(x86)" && !cfg!(target_arch = "x86_64") {
                record(format!("%{variable}%\\{relative}"), Ok("not applicable"));
            } else {
                record(
                    format!("%{variable}%\\{relative}"),
                    Err("Folder location unavailable".into()),
                );
            }
            continue;
        };
        let root = Path::new(&value);
        record(
            root.join(relative).display().to_string(),
            remove_folder(root, Path::new(relative)).map_err(|error| error.to_string()),
        );
    }
    for key in REGISTRY {
        record(
            (*key).into(),
            super::clear_default_extensions::delete_registry(key),
        );
    }
    for (root, audio) in WINDOWS_SETTINGS
        .iter()
        .map(|root| (*root, false))
        .chain([(AUDIO, true)])
    {
        match settings_keys(root, audio) {
            Ok(keys) if keys.is_empty() => record(root.into(), Ok("no TeamViewer entries")),
            Ok(keys) => {
                for key in keys {
                    record(
                        key.clone(),
                        super::clear_default_extensions::delete_registry(&key),
                    );
                }
            }
            Err(error) => record(root.into(), Err(error)),
        }
    }
    let report = format!("{failed} cleanup errors.\n{}", lines.join("\n"));
    if failed == 0 { Ok(report) } else { Err(report) }
}

fn settings_keys(root: &str, audio: bool) -> Result<Vec<String>, String> {
    match query_registry(root, true, audio)? {
        Some(listing) => Ok(parse_settings(root, &listing, audio)),
        None => {
            if super::clear_default_extensions::confirmed_absent(root, &mut |key| {
                query_registry(key, false, false)
            })? {
                Ok(Vec::new())
            } else {
                Err("Could not read Windows settings".into())
            }
        }
    }
}

fn query_registry(
    key: &str,
    recursive: bool,
    default_only: bool,
) -> Result<Option<String>, String> {
    use std::{
        os::windows::process::CommandExt,
        process::{Command, Stdio},
    };

    let mut command = Command::new(super::system::executable("reg.exe")?);
    command.args(["query", key, "/reg:64"]);
    if recursive {
        command.arg("/s");
    }
    if default_only {
        command.arg("/ve");
    }
    let output = command
        .stdin(Stdio::null())
        .creation_flags(0x08000000)
        .output()
        .map_err(|error| error.to_string())?;
    Ok(output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned()))
}

fn parse_settings(root: &str, listing: &str, audio: bool) -> Vec<String> {
    let expanded = root.replacen("HKCU", "HKEY_CURRENT_USER", 1);
    let prefix = format!("{}\\", expanded.to_ascii_lowercase());
    let mut current = None;
    let mut keys = std::collections::BTreeSet::new();
    for line in listing.lines() {
        let line = line.trim();
        if line.starts_with("HKEY_") {
            current = None;
            let lower = line.to_ascii_lowercase();
            if !lower.starts_with(&prefix) {
                continue;
            }
            if audio {
                // Audio entries have opaque names. Only their direct default
                // string value identifies the application that owns them.
                if !line[expanded.len() + 1..].contains('\\') {
                    current = Some(line.to_owned());
                }
            } else if owns_setting(&lower[prefix.len()..]) {
                keys.insert(line.to_owned());
            }
        } else if audio {
            if let Some((_, value)) = line.split_once("REG_SZ") {
                // Audio queries request only the default value with /ve.
                if owns_audio(value.trim()) {
                    if let Some(key) = &current {
                        keys.insert(key.clone());
                    }
                }
            }
        }
    }
    keys.into_iter().collect()
}

fn owns_setting(value: &str) -> bool {
    let value = value.to_ascii_lowercase().replace('#', "\\");
    value == "teamviewer.teamviewer"
        || value.ends_with(r"\teamviewer\teamviewer.exe")
        || value.ends_with(r"\teamviewer")
}

fn owns_audio(value: &str) -> bool {
    let executable = value.split_once("%b").map_or(value, |(path, _)| path);
    executable
        .to_ascii_lowercase()
        .ends_with(r"\teamviewer\teamviewer.exe")
}

fn remove_folder(root: &Path, relative: &Path) -> io::Result<&'static str> {
    use std::path::Component;

    if !root.is_absolute()
        || root.parent().is_none()
        || relative.file_name() != Some(std::ffi::OsStr::new("TeamViewer"))
        || relative
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(io::Error::other("Invalid TeamViewer cleanup path"));
    }
    let target = root.join(relative);
    // Reject junctions and links in the path so redirected user folders cannot
    // turn cleanup into deletion outside the expected location.
    for ancestor in target.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => {
                use std::os::windows::fs::MetadataExt;
                if !metadata.is_dir() || metadata.file_attributes() & 0x400 != 0 {
                    return Err(io::Error::other(
                        "Cleanup path contains a link, reparse point or non-directory",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    // std removes child symlinks/junctions themselves rather than following them.
    match fs::remove_dir_all(&target) {
        Ok(()) => Ok("deleted"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok("already clear"),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_settings_only_select_teamviewer_entries() {
        let root = WINDOWS_SETTINGS[0];
        let expanded = root.replacen("HKCU", "HKEY_CURRENT_USER", 1);
        let selected = format!(r"{expanded}\C:#Program Files#TeamViewer#TeamViewer.exe");
        let listing = format!(
            "{expanded}\n{selected}\n    Value REG_SZ anything\n{expanded}\\C:#Other#other.exe\n{expanded}\\C:#Other#TeamViewerHelper.exe\nHKEY_CURRENT_USER\\Unrelated\\TeamViewer\n"
        );
        assert_eq!(parse_settings(root, &listing, false), vec![selected]);
        assert!(owns_setting("TeamViewer.TeamViewer"));
        assert!(owns_setting(r"C:\Program Files\TeamViewer"));
        assert!(!owns_setting("OtherTeamViewer"));
    }

    #[test]
    fn audio_settings_only_select_entries_owned_by_teamviewer() {
        let expanded = AUDIO.replacen("HKCU", "HKEY_CURRENT_USER", 1);
        let selected = format!(r"{expanded}\opaque_id");
        let listing = format!(
            "{expanded}\n{selected}\n    (Standard)    REG_SZ    device|\\Device\\HarddiskVolume8\\Program Files\\TeamViewer\\TeamViewer.exe%b{{guid}}\n{expanded}\\other_id\n    (Default)    REG_SZ    device|C:\\Other\\Other.exe%b{{guid}}\n{expanded}\\nested\\child\n    (Default)    REG_SZ    C:\\Program Files\\TeamViewer\\TeamViewer.exe\n"
        );
        assert_eq!(parse_settings(AUDIO, &listing, true), vec![selected]);
        assert!(!owns_audio(r"C:\TeamViewer\TeamViewer.exe.backup"));
        assert!(!owns_audio(r"C:\Other\TeamViewer.exe"));
    }

    #[test]
    fn deletes_only_teamviewer_folder_and_handles_missing_folder() {
        let root =
            std::env::temp_dir().join(format!("toolbox-teamviewer-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(root.join("TeamViewer/nested")).unwrap();
        fs::write(root.join("TeamViewer/nested/log.txt"), "test").unwrap();
        fs::write(root.join("keep.txt"), "keep").unwrap();
        assert_eq!(
            remove_folder(&root, Path::new("TeamViewer")).unwrap(),
            "deleted"
        );
        assert!(root.join("keep.txt").exists());
        assert_eq!(
            remove_folder(&root, Path::new("TeamViewer")).unwrap(),
            "already clear"
        );
        assert!(remove_folder(&root, Path::new(".")).is_err());
        assert!(remove_folder(&root, Path::new(r"..\TeamViewer")).is_err());
        assert!(remove_folder(Path::new("relative"), Path::new("TeamViewer")).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn opening_module_waits_for_button() {
        let (crate::Module::QuickTool(mut state), task) = new() else {
            panic!("expected quick tool")
        };
        drop(task);
        assert!(matches!(state.status, super::super::Status::Ready { .. }));
        assert!(matches!(state.close(), crate::action::Action::Close));
        let mut ui = iced_test::simulator(state.view());
        let _ = ui.click("Clean up TeamViewer").unwrap();
        assert!(
            ui.into_messages()
                .any(|message| matches!(message, super::super::Message::Run))
        );
    }
}
