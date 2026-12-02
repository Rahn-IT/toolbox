#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Program name lookup is not supported on this platform.")]
    Unsupported,
    #[error("Could not read the program name: {0}")]
    Read(String),
    #[error("Invalid program name response: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("Program name lookup timed out.")]
    Timeout,
}

#[cfg(windows)]
const WINDOWS_NAME_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
try {
    $process = Get-Process -Id __PID__ -ErrorAction Stop
} catch {
    if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { 'null'; exit 0 }
    throw
}
$name = $process.ProcessName
if ($name -eq 'svchost') {
    try {
        $services = @(Get-CimInstance Win32_Service -Filter ("ProcessId=" + $process.Id) -ErrorAction Stop)
        $names = @($services | ForEach-Object {
            if (-not [string]::IsNullOrWhiteSpace($_.DisplayName)) { $_.DisplayName }
        } | Sort-Object -Unique)
        if ($names.Count -gt 0) { $name = 'svchost — ' + ($names -join ', ') }
    } catch { }
} else {
    try {
        $description = $process.MainModule.FileVersionInfo.FileDescription
        if (-not [string]::IsNullOrWhiteSpace($description)) { $name = $description.Trim() }
    } catch { }
}
ConvertTo-Json -Compress -InputObject $name
"#;

/// Returns hosted service names or a friendly file description, falling back to
/// the process name. Returns `None` if the process no longer exists.
/// Shared-host service names are candidates, not attribution of an individual socket.
/// PIDs can be reused, so this describes the process present at lookup time.
#[cfg(windows)]
pub async fn name(pid: u32) -> Result<Option<String>, Error> {
    use std::time::Duration;

    // Get-Process accepts signed 32-bit process identifiers.
    if pid > i32::MAX as u32 {
        return Ok(None);
    }
    let path = crate::quick_tools::system::executable("WindowsPowerShell/v1.0/powershell.exe")
        .map_err(Error::Read)?;
    let script = WINDOWS_NAME_SCRIPT.replace("__PID__", &pid.to_string());
    let mut command = tokio::process::Command::new(path);
    command
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &script,
        ])
        .creation_flags(0x0800_0000)
        .kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(10), command.output())
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|error| Error::Read(error.to_string()))?;
    if !output.status.success() {
        return Err(Error::Read(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// Returns the executable's filename, or `None` if the process has no executable
/// link (for example, an exited process or a kernel thread).
#[cfg(target_os = "linux")]
pub async fn name(pid: u32) -> Result<Option<String>, Error> {
    match tokio::fs::read_link(format!("/proc/{pid}/exe")).await {
        Ok(path) => Ok(path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(Error::Read(error.to_string())),
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub async fn name(_pid: u32) -> Result<Option<String>, Error> {
    Err(Error::Unsupported)
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_display_names_prefer_descriptions_and_service_names_with_fallbacks() {
        let path = crate::quick_tools::system::executable("WindowsPowerShell/v1.0/powershell.exe")
            .unwrap();
        for (process, description, services, expected) in [
            (
                "application",
                "Friendly Application",
                "",
                "Friendly Application",
            ),
            ("application", "   ", "", "application"),
            (
                "svchost",
                "Generic Service Host",
                "[pscustomobject]@{DisplayName='Zulu Service'}; [pscustomobject]@{DisplayName='Alpha Service'}; [pscustomobject]@{DisplayName='Alpha Service'}",
                "svchost — Alpha Service, Zulu Service",
            ),
            (
                "svchost",
                "Generic Service Host",
                "throw 'Service lookup denied'",
                "svchost",
            ),
            ("svchost", "Generic Service Host", "", "svchost"),
        ] {
            let mocks = format!(
                "function Get-Process {{ param($Id, $ErrorAction) [pscustomobject]@{{Id=$Id; ProcessName='{process}'; MainModule=[pscustomobject]@{{FileVersionInfo=[pscustomobject]@{{FileDescription='{description}'}}}}}} }}\nfunction Get-CimInstance {{ param($ClassName, $Filter, $ErrorAction) {services} }}\n"
            );
            let script = mocks + &WINDOWS_NAME_SCRIPT.replace("__PID__", "1234");
            let mut command = tokio::process::Command::new(&path);
            command
                .args([
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    &script,
                ])
                .creation_flags(0x0800_0000)
                .kill_on_drop(true);
            let output = tokio::time::timeout(std::time::Duration::from_secs(10), command.output())
                .await
                .unwrap()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                serde_json::from_slice::<Option<String>>(&output.stdout)
                    .unwrap()
                    .as_deref(),
                Some(expected)
            );
        }
    }

    #[tokio::test]
    async fn finds_own_program_name() {
        let path = std::env::current_exe().unwrap();
        #[cfg(windows)]
        let expected = path.file_stem().unwrap();
        #[cfg(target_os = "linux")]
        let expected = path.file_name().unwrap();
        assert_eq!(
            name(std::process::id()).await.unwrap().as_deref(),
            Some(expected.to_str().unwrap())
        );
    }

    #[tokio::test]
    async fn missing_process_has_no_name() {
        assert_eq!(name(i32::MAX as u32).await.unwrap(), None);
    }
}
