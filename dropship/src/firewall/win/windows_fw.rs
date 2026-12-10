use std::{
    ffi::OsString,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
};

use windows::{
    Win32::{
        NetworkManagement::WindowsFirewall::{
            INetFwPolicy2, INetFwRule, INetFwRules, NetFwPolicy2,
        },
        System::{
            Com::{CLSCTX_ALL, CoCreateInstance},
            Ole::IEnumVARIANT,
            SystemInformation::{GetSystemDirectoryW, GetSystemWindowsDirectoryW},
            Variant::{VARIANT, VariantClear},
        },
    },
    core::{BSTR, Interface},
};

pub fn path_to_bstr(path: &PathBuf) -> BSTR {
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    BSTR::from_wide(&wide)
}

pub fn bstr_to_path(bstr: &BSTR) -> PathBuf {
    PathBuf::from(OsString::from_wide(bstr))
}

/* pub fn create_rule(
    name: &str,
    group: &str,
    path: &PathBuf,
    direction: Direction,
    action: Action,
    enabled: bool,
) -> windows::core::Result<INetFwRule> {
    debug_assert!(path_to_bstr(path) == path_to_bstr(path));

    unsafe {
        let rules = get_rules()?;
        let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_ALL)?;

        rule.SetName(&BSTR::from(name))?;
        rule.SetGrouping(&BSTR::from(group))?;
        rule.SetApplicationName(&path_to_bstr(path))?;
        rule.SetAction(action.into())?;
        rule.SetEnabled(enabled.into())?;
        rule.SetDirection(direction.into())?;
        rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
        rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)?;

        rules.Add(&rule)?;
        Ok(rule)
    }
} */

/// deletes exactly this rule.
///
/// NOTE (security hardening) the windows api can only remove rules by name, and
/// names are not unique. so the rule is first renamed to a random name that no
/// other rule has, then removed by that name. removing by the original name could
/// also delete unrelated rules that happen to share it
pub fn delete_rule(rule: INetFwRule) -> windows::core::Result<()> {
    unsafe {
        let name = BSTR::from(format!("dropship/delete/{:032x}", rand::random::<u128>()));

        let rules = get_rules()?;

        // failing to disable is not a reason to keep it
        if let Err(e) = rule.SetEnabled(false.into()) {
            log::error!("{}", e);
        }

        rule.SetName(&name)?;
        rules.Remove(&name)?;
        Ok(())
    }
}

/// asks windows for a directory with one of the GetXDirectoryW functions
fn directory_from_windows(get: unsafe fn(Option<&mut [u16]>) -> u32) -> Option<PathBuf> {
    let mut buffer = [0u16; 512];

    let len = unsafe { get(Some(&mut buffer)) } as usize;

    // 0 is an error. a value that is not under the buffer size means it did not fit
    if len == 0 || len >= buffer.len() {
        return None;
    }

    Some(PathBuf::from(OsString::from_wide(&buffer[..len])))
}

/// full path of a program in the windows system directory (C:\Windows\System32)
///
/// NOTE (security hardening) programs are never started by bare name. this app runs
/// with administrator rights, and a bare name is looked up in this executable's own
/// folder first, so a planted "ipconfig.exe" next to dropship would be started instead
pub fn system32_program(name: &str) -> Option<PathBuf> {
    let path = directory_from_windows(GetSystemDirectoryW)?.join(name);
    path.is_file().then_some(path)
}

/// full path of a program in the windows directory (C:\Windows)
pub fn windows_program(name: &str) -> Option<PathBuf> {
    let path = directory_from_windows(GetSystemWindowsDirectoryW)?.join(name);
    path.is_file().then_some(path)
}

/// global windows firewall rules to default
/// this should be the same as doing it in control panel
pub unsafe fn reset_global_windows_firewall() -> windows::core::Result<()> {
    unsafe {
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL)?;
        policy.RestoreLocalFirewallDefaults()
    }
}

/// runs command "ipconfig /flushdns"
pub unsafe fn flush_dns() {
    let Some(ipconfig) = system32_program("ipconfig.exe") else {
        log::error!("failed to find ipconfig.exe in the windows system directory");
        return;
    };

    let output = std::process::Command::new(ipconfig).arg("/flushdns").output();

    match output {
        Ok(output) if output.status.success() => {
            log::debug!(
                "{}",
                String::from_utf8_lossy(&output.stdout).to_ascii_lowercase()
            );
        }
        Ok(output) => {
            log::error!(
                "command failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Err(e) => {
            log::error!("failed to start command: {e}");
        }
    }
}

pub unsafe fn get_rules() -> windows::core::Result<INetFwRules> {
    unsafe {
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL)?;
        policy.Rules()
    }
}

pub fn iter_rules() -> windows::core::Result<RuleIter> {
    unsafe {
        let _rules = get_rules()?;
        let enum_variant = _rules._NewEnum()?.cast::<IEnumVARIANT>()?;

        Ok(RuleIter {
            _rules,
            enum_variant,
            group: None,
            direction: None,
            name: None,
        })
    }
}

pub struct RuleIter {
    _rules: INetFwRules,
    enum_variant: IEnumVARIANT,
    group: Option<BSTR>,
    direction: Option<Direction>,
    name: Option<BSTR>,
}

impl RuleIter {
    pub fn with_group(mut self, group: &str) -> Self {
        self.group = Some(BSTR::from(group));
        self
    }

    pub fn with_direction(mut self, direction: Direction) -> Self {
        self.direction = Some(direction);
        self
    }

    pub fn with_name(mut self, name: &str) -> Self {
        self.name = Some(BSTR::from(name));
        self
    }
}

impl Iterator for RuleIter {
    // type Item = windows::core::Result<INetFwRule>;
    type Item = INetFwRule;

    fn next(&mut self) -> Option<Self::Item> {
        unsafe {
            loop {
                let mut variants = [VARIANT::default(); 1];
                let mut fetched = 0;

                let hr = self.enum_variant.Next(&mut variants, &mut fetched);

                match hr.ok() {
                    Ok(()) if fetched == 1 => {}
                    Ok(()) => return None,
                    Err(e) => {
                        log::error!("{}", e);

                        return None;
                    }
                }

                let variant = std::mem::take(&mut variants[0]);
                let _guard = scopeguard::guard(variant, |mut v| {
                    let _ = VariantClear(&mut v);
                });

                // REVIEW
                if _guard.vt() != windows::Win32::System::Variant::VT_DISPATCH {
                    continue;
                }

                let dispatch = match _guard.Anonymous.Anonymous.Anonymous.pdispVal.as_ref() {
                    Some(d) => d,
                    None => continue,
                };

                let rule = match dispatch.cast::<INetFwRule>() {
                    Ok(r) => r,
                    Err(_) => continue,
                };

                if let Some(ref target) = self.group {
                    let group = match rule.Grouping() {
                        Ok(g) => g,
                        Err(_) => continue,
                    };
                    if group != *target {
                        continue;
                    }
                }

                if let Some(ref target) = self.direction {
                    let dir = match rule.Direction() {
                        Ok(d) => d,
                        Err(_) => continue,
                    };
                    if dir != windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_RULE_DIRECTION::from(*target) {
                        continue;
                    }
                }

                if let Some(ref target) = self.name {
                    let name = match rule.Name() {
                        Ok(n) => n,
                        Err(_) => continue,
                    };
                    if name != *target {
                        continue;
                    }
                }

                return Some(rule);
            }
        }
    }
}

// web https://github.com/lhenry-dev/windows-firewall-rs/blob/main/src/firewall_rule/types/direction.rs
#[derive(Copy, Clone)]
pub enum Direction {
    Incoming,
    Outgoing,
    // Max,
}

impl From<Direction> for windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_RULE_DIRECTION {
    fn from(direction: Direction) -> Self {
        match direction {
            Direction::Incoming => {
                windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_RULE_DIR_IN
            }
            Direction::Outgoing => {
                windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_RULE_DIR_OUT
            } // Direction::Max => {
              //     windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_RULE_DIR_MAX
              // }
        }
    }
}

// web https://github.com/lhenry-dev/windows-firewall-rs/blob/main/src/firewall_rule/types/action.rs
#[derive(Copy, Clone)]
pub enum Action {
    Block,
    Allow,
    // Max,
}

impl From<Action> for windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_ACTION {
    fn from(action: Action) -> Self {
        match action {
            Action::Block => {
                windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_ACTION_BLOCK
            }
            Action::Allow => {
                windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_ACTION_ALLOW
            } // Action::Max => windows::Win32::NetworkManagement::WindowsFirewall::NET_FW_ACTION_MAX,
        }
    }
}
