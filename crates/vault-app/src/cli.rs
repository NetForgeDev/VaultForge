use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchAction {
    Dashboard,
    Context { paths: Vec<PathBuf> },
    Unlock { path: PathBuf },
    AutoRelock { record_id: String },
    Agent,
    RegisterShell,
    UnregisterShell,
    RelockAll,
    CheckLocked,
}

pub fn parse_args<I, S>(args: I) -> LaunchAction
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut iter = args.into_iter().map(Into::into);
    let Some(first) = iter.next() else {
        return LaunchAction::Dashboard;
    };

    match first.as_str() {
        "--context" => {
            let paths: Vec<PathBuf> = iter.map(PathBuf::from).collect();
            if paths.is_empty() {
                LaunchAction::Dashboard
            } else {
                LaunchAction::Context { paths }
            }
        }
        "--unlock" => match iter.next() {
            Some(path) => LaunchAction::Unlock {
                path: PathBuf::from(path),
            },
            None => LaunchAction::Dashboard,
        },
        "--auto-relock" => match iter.next() {
            Some(record_id) => LaunchAction::AutoRelock { record_id },
            None => LaunchAction::Dashboard,
        },
        "--agent" => LaunchAction::Agent,
        "--register" => LaunchAction::RegisterShell,
        "--unregister" => LaunchAction::UnregisterShell,
        "--relock-all" => LaunchAction::RelockAll,
        "--check-locked" => LaunchAction::CheckLocked,
        "--dashboard" => LaunchAction::Dashboard,
        other => {
            let path = PathBuf::from(other);
            if !path.exists() {
                LaunchAction::Dashboard
            } else if let Some(vault_target) = vault_core::resolve_vault_target(&path) {
                LaunchAction::Unlock { path: vault_target }
            } else {
                LaunchAction::Context { paths: vec![path] }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_launch_modes() {
        assert_eq!(parse_args(Vec::<String>::new()), LaunchAction::Dashboard);
        assert_eq!(
            parse_args(["--context", "a.txt", "dir"]),
            LaunchAction::Context {
                paths: vec![PathBuf::from("a.txt"), PathBuf::from("dir")]
            }
        );
        assert_eq!(
            parse_args(["--unlock", "secret.vfg"]),
            LaunchAction::Unlock {
                path: PathBuf::from("secret.vfg")
            }
        );
        assert_eq!(
            parse_args(["--auto-relock", "rec-1"]),
            LaunchAction::AutoRelock {
                record_id: "rec-1".to_owned()
            }
        );
        assert_eq!(parse_args(["--register"]), LaunchAction::RegisterShell);
        assert_eq!(parse_args(["--agent"]), LaunchAction::Agent);
        assert_eq!(parse_args(["--unregister"]), LaunchAction::UnregisterShell);
        assert_eq!(parse_args(["--relock-all"]), LaunchAction::RelockAll);
        assert_eq!(parse_args(["--check-locked"]), LaunchAction::CheckLocked);
    }
}
