use std::fmt::Write;

use crate::policy::loader::{ConfigOrigin, PolicyProvenance, ProfileTraceNode};
use crate::policy::{
    is_glob_pattern, AudioConfig, CommandExec, CommandFormat, CommandSpec, EntryKind, EnvVarSpec,
    GpuConfig, GpuDeviceSelector, GpuMissing, GpuPrimarySelector, HeadlessGui, MissingPolicy,
    PathRule, Policy, TmpfsSize, WorkspacePrimary, WriteMissing,
};

const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 30;
const DEFAULT_COMMAND_MAX_OUTPUT_BYTES: usize = 65536;

/// Output verbosity for `--show`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderMode {
    /// Omit default/empty fields and use scalar shorthands matching `etc/agentwrap/` style.
    Compact,
    /// Emit all fields and normalized defaults explicitly in expanded form.
    Full,
}

/// Renders a merged policy as valid `schema_version: 1` YAML with a provenance comment header.
pub fn render_policy_yaml(
    policy: &Policy,
    provenance: &PolicyProvenance,
    mode: RenderMode,
) -> String {
    let mut out = String::new();
    write_provenance_header(&mut out, provenance);
    out.push_str("schema_version: 1\n");

    write_workspace_section(&mut out, policy, mode);
    write_filesystem_section(&mut out, policy, mode);
    write_network_section(&mut out, policy);
    write_gpu_section(&mut out, policy, mode);
    write_audio_section(&mut out, policy, mode);
    write_environment_section(&mut out, policy, mode);
    out
}

fn write_provenance_header(out: &mut String, prov: &PolicyProvenance) {
    let has_extras = !prov.base_profile.extends.is_empty()
        || !prov.cli_profiles.is_empty()
        || !prov.env_profiles.is_empty()
        || !prov.cli_overrides.is_empty();
    if !has_extras {
        let _ = writeln!(out, "# Sources: {}", format_trace_label(&prov.base_profile));
        return;
    }

    out.push_str("# Sources:\n");
    out.push_str("#   base:\n");
    write_trace_root(out, &prov.base_profile);

    if !prov.cli_profiles.is_empty() {
        out.push_str("#   cli (-p):\n");
        for node in &prov.cli_profiles {
            write_trace_root(out, node);
        }
    }
    if !prov.env_profiles.is_empty() {
        out.push_str("#   env (AGENTWRAP_PROFILES):\n");
        for node in &prov.env_profiles {
            write_trace_root(out, node);
        }
    }
    if !prov.cli_overrides.is_empty() {
        let _ = writeln!(out, "#   cli overrides: {}", prov.cli_overrides.join(", "));
    }
    let _ = writeln!(out, "# Merge order: {}", prov.merge_order.join(" -> "));
}

fn write_trace_root(out: &mut String, node: &ProfileTraceNode) {
    let _ = writeln!(out, "#     {}", format_trace_label(node));
    write_trace_children(out, &node.extends, "#       ");
}

fn write_trace_children(out: &mut String, children: &[ProfileTraceNode], prefix: &str) {
    for (idx, child) in children.iter().enumerate() {
        let is_last = idx + 1 == children.len();
        let branch = if is_last { "└─ " } else { "├─ " };
        let _ = writeln!(out, "{prefix}{branch}{}", format_trace_label(child));
        let next_prefix = format!("{prefix}{}", if is_last { "   " } else { "│  " });
        write_trace_children(out, &child.extends, &next_prefix);
    }
}

fn format_trace_label(node: &ProfileTraceNode) -> String {
    let origin = match (node.origin, node.overrides_system) {
        (ConfigOrigin::User, true) => "user, overrides system",
        (ConfigOrigin::User, false) => "user",
        (ConfigOrigin::System, _) => "system",
    };
    if node.already_applied {
        format!("{} ({origin}) [already applied]", node.requested)
    } else {
        format!("{} ({origin})", node.requested)
    }
}

fn write_workspace_section(out: &mut String, policy: &Policy, mode: RenderMode) {
    out.push_str("\nworkspace:\n");
    match &policy.workspace.primary {
        WorkspacePrimary::Git => out.push_str("  primary: git\n"),
        WorkspacePrimary::Cwd => out.push_str("  primary: cwd\n"),
        WorkspacePrimary::Path(p) => {
            let _ = writeln!(out, "  primary: {}", yaml_scalar(p));
        }
        WorkspacePrimary::Command(cmd) => {
            let _ = writeln!(out, "  primary: {{ command: {} }}", yaml_flow_scalar(cmd));
        }
    }

    if !policy.workspace.additional.is_empty() {
        out.push_str("  additional:\n");
        for item in &policy.workspace.additional {
            let _ = writeln!(out, "    - {}", yaml_scalar(item));
        }
    } else if mode == RenderMode::Full {
        out.push_str("  additional: []\n");
    }
}

fn write_filesystem_section(out: &mut String, policy: &Policy, mode: RenderMode) {
    let gs = policy.filesystem.glob_scan;
    let has_depth = gs.max_depth.is_some();
    let has_custom_matches = gs.max_matches != crate::policy::DEFAULT_GLOB_MAX_MATCHES;
    let has_glob_scan = mode == RenderMode::Full || has_depth || has_custom_matches;
    let has_paths = !policy.filesystem.paths.is_empty();
    if mode == RenderMode::Compact && !has_glob_scan && !has_paths {
        return;
    }

    out.push_str("\nfilesystem:\n");
    if has_glob_scan {
        out.push_str("  glob_scan:\n");
        match gs.max_depth {
            Some(depth) => {
                let _ = writeln!(out, "    max_depth: {depth}");
            }
            None if mode == RenderMode::Full => {
                out.push_str("    max_depth: null\n");
            }
            None => {}
        }
        if mode == RenderMode::Full || has_custom_matches {
            let _ = writeln!(out, "    max_matches: {}", gs.max_matches);
        }
    }

    if has_paths {
        out.push_str("  paths:\n");
        for (key, rule) in &policy.filesystem.paths {
            let _ = writeln!(
                out,
                "    {}: {}",
                yaml_double_quoted(key),
                format_path_rule(key, rule, mode)
            );
        }
    } else if mode == RenderMode::Full {
        out.push_str("  paths: {}\n");
    }
}

fn format_path_rule(key: &str, rule: &PathRule, mode: RenderMode) -> String {
    match mode {
        RenderMode::Compact => format_path_rule_compact(key, rule),
        RenderMode::Full => format_path_rule_full(rule),
    }
}

fn format_path_rule_compact(key: &str, rule: &PathRule) -> String {
    match rule {
        PathRule::Read {
            missing: MissingPolicy::Skip,
        } => "read".to_string(),
        PathRule::Read {
            missing: MissingPolicy::Error,
        } => "{ mode: read, if_missing: error }".to_string(),
        PathRule::Read {
            missing: MissingPolicy::Reserve(EntryKind::Dir),
        } => "{ mode: read, if_missing: reserve }".to_string(),
        PathRule::Read {
            missing: MissingPolicy::Reserve(EntryKind::File),
        } => "{ mode: read, if_missing: reserve, kind: file }".to_string(),

        PathRule::Write {
            missing: WriteMissing::Skip,
        } => "write".to_string(),
        PathRule::Write {
            missing: WriteMissing::Error,
        } => "{ mode: write, if_missing: error }".to_string(),

        PathRule::Dev {
            missing: WriteMissing::Skip,
        } => "dev".to_string(),
        PathRule::Dev {
            missing: WriteMissing::Error,
        } => "{ mode: dev, if_missing: error }".to_string(),

        PathRule::Deny {
            missing: MissingPolicy::Reserve(EntryKind::Dir),
        } => "deny".to_string(),
        PathRule::Deny {
            missing: MissingPolicy::Reserve(EntryKind::File),
        } => "{ mode: deny, kind: file }".to_string(),
        PathRule::Deny {
            missing: MissingPolicy::Skip,
        } if is_glob_pattern(key) => "deny".to_string(),
        PathRule::Deny {
            missing: MissingPolicy::Skip,
        } => "{ mode: deny, if_missing: skip }".to_string(),
        PathRule::Deny {
            missing: MissingPolicy::Error,
        } => "{ mode: deny, if_missing: error }".to_string(),

        PathRule::Tmpfs { size } if *size == TmpfsSize::default() => "tmpfs".to_string(),
        PathRule::Tmpfs { size } => format!("{{ mode: tmpfs, size: {} }}", size.describe()),
        PathRule::Ephemeral { name } => format!("{{ mode: ephemeral, name: {name} }}"),
        PathRule::Cache { name } => format!("{{ mode: cache, name: {name} }}"),
    }
}

fn format_path_rule_full(rule: &PathRule) -> String {
    match rule {
        PathRule::Read {
            missing: MissingPolicy::Skip,
        } => "{ mode: read, if_missing: skip }".to_string(),
        PathRule::Read {
            missing: MissingPolicy::Error,
        } => "{ mode: read, if_missing: error }".to_string(),
        PathRule::Read {
            missing: MissingPolicy::Reserve(kind),
        } => format!(
            "{{ mode: read, if_missing: reserve, kind: {} }}",
            entry_kind_str(*kind)
        ),

        PathRule::Write {
            missing: WriteMissing::Skip,
        } => "{ mode: write, if_missing: skip }".to_string(),
        PathRule::Write {
            missing: WriteMissing::Error,
        } => "{ mode: write, if_missing: error }".to_string(),

        PathRule::Dev {
            missing: WriteMissing::Skip,
        } => "{ mode: dev, if_missing: skip }".to_string(),
        PathRule::Dev {
            missing: WriteMissing::Error,
        } => "{ mode: dev, if_missing: error }".to_string(),

        PathRule::Deny {
            missing: MissingPolicy::Skip,
        } => "{ mode: deny, if_missing: skip }".to_string(),
        PathRule::Deny {
            missing: MissingPolicy::Error,
        } => "{ mode: deny, if_missing: error }".to_string(),
        PathRule::Deny {
            missing: MissingPolicy::Reserve(kind),
        } => format!(
            "{{ mode: deny, if_missing: reserve, kind: {} }}",
            entry_kind_str(*kind)
        ),

        PathRule::Tmpfs { size } => format!("{{ mode: tmpfs, size: {} }}", size.describe()),
        PathRule::Ephemeral { name } => format!("{{ mode: ephemeral, name: {name} }}"),
        PathRule::Cache { name } => format!("{{ mode: cache, name: {name} }}"),
    }
}

fn entry_kind_str(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::Dir => "dir",
        EntryKind::File => "file",
    }
}

fn write_network_section(out: &mut String, policy: &Policy) {
    out.push_str("\nnetwork:\n");
    let _ = writeln!(out, "  mode: {}", policy.network.mode.as_str());
}

fn write_gpu_section(out: &mut String, policy: &Policy, mode: RenderMode) {
    if mode == RenderMode::Compact && policy.gpu == GpuConfig::default() {
        return;
    }
    out.push_str("\ngpu:\n");
    let _ = writeln!(out, "  mode: {}", policy.gpu.mode.as_str());
    if mode == RenderMode::Full || policy.gpu.device != GpuDeviceSelector::All {
        let _ = writeln!(out, "  device: {}", yaml_scalar(policy.gpu.device.as_str()));
    }
    if mode == RenderMode::Full || policy.gpu.primary != GpuPrimarySelector::Auto {
        let _ = writeln!(out, "  primary: {}", yaml_scalar(policy.gpu.primary.as_str()));
    }
    if mode == RenderMode::Full || policy.gpu.if_missing != GpuMissing::Skip {
        let _ = writeln!(out, "  if_missing: {}", policy.gpu.if_missing.as_str());
    }
    if mode == RenderMode::Full || policy.gpu.headless_gui != HeadlessGui::Builtin {
        match &policy.gpu.headless_gui {
            HeadlessGui::Builtin => out.push_str("  headless_gui: builtin\n"),
            HeadlessGui::None => out.push_str("  headless_gui: none\n"),
            HeadlessGui::Command(argv) if argv.len() == 1 => {
                let _ = writeln!(out, "  headless_gui: {}", yaml_scalar(&argv[0]));
            }
            HeadlessGui::Command(argv) => {
                let items: Vec<String> = argv.iter().map(|a| yaml_flow_scalar(a)).collect();
                let _ = writeln!(out, "  headless_gui: [{}]", items.join(", "));
            }
        }
    }
}

fn write_audio_section(out: &mut String, policy: &Policy, mode: RenderMode) {
    if mode == RenderMode::Compact && policy.audio == AudioConfig::default() {
        return;
    }
    out.push_str("\naudio:\n");
    let _ = writeln!(out, "  mode: {}", policy.audio.mode.as_str());
}

fn write_environment_section(out: &mut String, policy: &Policy, mode: RenderMode) {
    let env = &policy.environment;
    let has_any = !env.path.is_empty()
        || !env.env_files.is_empty()
        || !env.variables.is_empty()
        || !env.commands.is_empty();
    if mode == RenderMode::Compact && !has_any {
        return;
    }

    out.push_str("\nenvironment:\n");

    if !env.path.is_empty() {
        out.push_str("  path:\n");
        for item in &env.path {
            let _ = writeln!(out, "    - {}", yaml_scalar(item));
        }
    } else if mode == RenderMode::Full {
        out.push_str("  path: []\n");
    }

    if !env.env_files.is_empty() {
        out.push_str("  env_files:\n");
        for item in &env.env_files {
            let _ = writeln!(out, "    - {}", yaml_scalar(item));
        }
    } else if mode == RenderMode::Full {
        out.push_str("  env_files: []\n");
    }

    if !env.variables.is_empty() {
        out.push_str("  variables:\n");
        for (name, spec) in &env.variables {
            write_env_var(out, name, spec, mode);
        }
    } else if mode == RenderMode::Full {
        out.push_str("  variables: {}\n");
    }

    if !env.commands.is_empty() {
        out.push_str("  commands:\n");
        for (name, spec) in &env.commands {
            write_command_spec(out, name, spec, mode);
        }
    } else if mode == RenderMode::Full {
        out.push_str("  commands: {}\n");
    }
}

fn write_env_var(out: &mut String, name: &str, spec: &EnvVarSpec, mode: RenderMode) {
    match (spec, mode) {
        (EnvVarSpec::Pass { required: false }, RenderMode::Compact) => {
            let _ = writeln!(out, "    {name}: pass");
        }
        (EnvVarSpec::Pass { required }, _) => {
            let _ = writeln!(out, "    {name}:");
            out.push_str("      type: pass\n");
            let _ = writeln!(out, "      required: {required}");
        }
        (EnvVarSpec::Drop, RenderMode::Compact) => {
            let _ = writeln!(out, "    {name}: drop");
        }
        (EnvVarSpec::Drop, RenderMode::Full) => {
            let _ = writeln!(out, "    {name}:");
            out.push_str("      type: drop\n");
        }
        (EnvVarSpec::Set { value, expand_tilde }, _) => {
            let _ = writeln!(out, "    {name}:");
            out.push_str("      type: set\n");
            write_yaml_field_str(out, "      ", "value", value);
            if mode == RenderMode::Full || *expand_tilde {
                let _ = writeln!(out, "      expand_tilde: {expand_tilde}");
            }
        }
        (
            EnvVarSpec::File {
                path,
                trim,
                required,
            },
            _,
        ) => {
            let _ = writeln!(out, "    {name}:");
            out.push_str("      type: file\n");
            let _ = writeln!(out, "      path: {}", yaml_scalar(path));
            if mode == RenderMode::Full || !*trim {
                let _ = writeln!(out, "      trim: {trim}");
            }
            if mode == RenderMode::Full || !*required {
                let _ = writeln!(out, "      required: {required}");
            }
        }
        (
            EnvVarSpec::CommandOutput {
                source,
                key,
                required,
            },
            _,
        ) => {
            let _ = writeln!(out, "    {name}:");
            out.push_str("      type: command_output\n");
            let _ = writeln!(out, "      source: {}", yaml_scalar(source));
            if let Some(k) = key {
                let _ = writeln!(out, "      key: {}", yaml_scalar(k));
            }
            if mode == RenderMode::Full || !*required {
                let _ = writeln!(out, "      required: {required}");
            }
        }
    }
}

fn write_command_spec(out: &mut String, name: &str, spec: &CommandSpec, mode: RenderMode) {
    let _ = writeln!(out, "    {}:", yaml_key(name));
    match &spec.exec {
        CommandExec::Argv(argv) => {
            let items: Vec<String> = argv.iter().map(|a| yaml_flow_scalar(a)).collect();
            let _ = writeln!(out, "      argv: [{}]", items.join(", "));
        }
        CommandExec::Shell(script) => {
            write_yaml_field_str(out, "      ", "shell", script);
        }
    }
    if mode == RenderMode::Full || spec.format != CommandFormat::Text {
        let _ = writeln!(out, "      format: {}", spec.format.as_str());
    }
    if mode == RenderMode::Full || spec.timeout_secs != DEFAULT_COMMAND_TIMEOUT_SECS {
        let _ = writeln!(out, "      timeout_secs: {}", spec.timeout_secs);
    }
    if mode == RenderMode::Full || spec.max_output_bytes != DEFAULT_COMMAND_MAX_OUTPUT_BYTES {
        let _ = writeln!(out, "      max_output_bytes: {}", spec.max_output_bytes);
    }
}

/// Emits a string field, using a YAML literal block scalar (`|` / `|-`) for multiline printable text.
fn write_yaml_field_str(out: &mut String, indent: &str, key: &str, val: &str) {
    if can_use_literal_block(val) {
        let (chomp, body) = if let Some(stripped) = val.strip_suffix('\n') {
            if stripped.ends_with('\n') {
                ("|+", stripped)
            } else {
                ("|", stripped)
            }
        } else {
            ("|-", val)
        };
        let _ = writeln!(out, "{indent}{key}: {chomp}");
        for line in body.split('\n') {
            if line.is_empty() {
                out.push('\n');
            } else {
                let _ = writeln!(out, "{indent}  {line}");
            }
        }
    } else {
        let _ = writeln!(out, "{indent}{key}: {}", yaml_scalar(val));
    }
}

fn can_use_literal_block(s: &str) -> bool {
    if !s.contains('\n') {
        return false;
    }
    // Reject CR, control chars, or leading whitespace on the first line (which needs an explicit indent indicator).
    if s.starts_with(' ') || s.starts_with('\t') {
        return false;
    }
    s.chars()
        .all(|c| c == '\n' || c == '\t' || (!c.is_control() && c != '\u{0085}' && c != '\u{2028}' && c != '\u{2029}'))
}

fn yaml_key(s: &str) -> String {
    if is_safe_plain_scalar(s, true) {
        s.to_string()
    } else {
        yaml_double_quoted(s)
    }
}

fn yaml_scalar(s: &str) -> String {
    if is_safe_plain_scalar(s, false) {
        s.to_string()
    } else {
        yaml_double_quoted(s)
    }
}

fn yaml_flow_scalar(s: &str) -> String {
    if is_safe_plain_scalar(s, true) {
        s.to_string()
    } else {
        yaml_double_quoted(s)
    }
}

fn is_safe_plain_scalar(s: &str, flow_context: bool) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.trim() != s {
        return false;
    }
    if matches!(
        s,
        "null" | "Null" | "NULL" | "~" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
    ) || s.parse::<i64>().is_ok()
    {
        return false;
    }
    let first = s.as_bytes()[0];
    if matches!(
        first,
        b'-' | b'?' | b':' | b',' | b'[' | b']' | b'{' | b'}' | b'#' | b'&' | b'*' | b'!' | b'|'
            | b'>' | b'\'' | b'"' | b'%' | b'@' | b'`'
    ) {
        return false;
    }
    if s.contains(": ") || s.contains(" #") || s.ends_with(':') {
        return false;
    }
    for ch in s.chars() {
        if ch.is_control() || ch == '\t' {
            return false;
        }
        if flow_context && matches!(ch, ',' | '[' | ']' | '{' | '}') {
            return false;
        }
    }
    true
}

fn yaml_double_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use nix::unistd::Uid;

    use super::*;
    use crate::cli::{parse_args, CliAction};
    use crate::policy::loader::{load_and_merge_policy_with_provenance, ConfigSource};
    use crate::policy::merge::{merge_layers, validate_merged_policy};
    use crate::policy::yaml::{parse_policy_yaml, FileKind};
    use crate::policy::{
        EnvironmentConfig, FilesystemConfig, MountName, NetworkConfig, NetworkMode, PathRule,
        WorkspaceConfig,
    };

    fn assert_roundtrip(policy: &Policy, prov: &PolicyProvenance) {
        for mode in [RenderMode::Compact, RenderMode::Full] {
            let rendered = render_policy_yaml(policy, prov, mode);
            let raw = parse_policy_yaml(&rendered, "rendered.yaml", FileKind::SystemDefault)
                .unwrap_or_else(|e| panic!("failed to re-parse {mode:?} YAML:\n{rendered}\nerr: {e}"));
            let rebuilt = merge_layers(&[raw], policy.protected_config_dirs.clone());
            validate_merged_policy(&rebuilt).unwrap();
            assert_eq!(
                rebuilt, *policy,
                "round-trip mismatch in {mode:?} mode:\n{rendered}"
            );
        }
    }

    #[test]
    fn roundtrips_packaged_profiles_and_user_overrides() {
        use crate::policy::test_support::{harden_config_tree, stage_config_dir};

        let tmp = tempfile::tempdir().unwrap();
        let sys = tmp.path().join("etc");
        let usr = tmp.path().join("user");
        stage_config_dir(std::path::Path::new("etc/agentwrap"), &sys);
        std::fs::create_dir_all(usr.join("profiles")).unwrap();
        std::fs::write(
            usr.join("defaults.yaml"),
            "schema_version: 1\nextends: [system:defaults, node]\n",
        )
        .unwrap();
        std::fs::write(
            usr.join("profiles/node.yaml"),
            "schema_version: 1\nextends: system:node\nenvironment:\n  path-append: [~/tools/bin]\n",
        )
        .unwrap();
        harden_config_tree(&usr);

        let src = ConfigSource {
            system_dir: sys,
            user_dir: Some(usr),
            default_home_config_dir: None,
            owner_uid: Uid::current(),
            strict_root_defaults: false,
        };

        // System defaults alone via -p system:defaults
        let CliAction::Show { policy: sys_args, .. } =
            parse_args(["agentwrap", "-p", "system:defaults", "--show"]).unwrap()
        else {
            panic!("expected Show");
        };
        let loaded = load_and_merge_policy_with_provenance(&src, &sys_args, None).unwrap();
        assert_roundtrip(&loaded.policy, &loaded.provenance);
        let compact = render_policy_yaml(&loaded.policy, &loaded.provenance, RenderMode::Compact);
        assert!(compact.contains("# Sources: system:defaults (system)"));
        assert!(compact.contains("\":workspace\": write"));
        assert!(compact.contains("HOME: pass"));
        assert!(!compact.contains("glob_scan"));

        let full = render_policy_yaml(&loaded.policy, &loaded.provenance, RenderMode::Full);
        assert!(full.contains("glob_scan:\n    max_depth: null\n    max_matches: 8192"));
        assert!(full.contains("\":workspace\": { mode: write, if_missing: skip }"));
        assert!(full.contains("required: false"));

        // Complex composed profiles with user default, overrides, commands, globs, and env profiles
        let CliAction::Show { policy: args, .. } = parse_args([
            "agentwrap",
            "-p",
            "pi,aws,gcp,deny-secrets",
            "-r",
            "~/notes",
            "--net",
            "none",
            "--show",
        ])
        .unwrap()
        else {
            panic!("expected Show");
        };
        let loaded =
            load_and_merge_policy_with_provenance(&src, &args, Some("ro,offline")).unwrap();
        assert_roundtrip(&loaded.policy, &loaded.provenance);

        let compact = render_policy_yaml(&loaded.policy, &loaded.provenance, RenderMode::Compact);
        assert!(compact.contains("# Sources:"));
        assert!(compact.contains("#   base:"));
        assert!(compact.contains("defaults (user, overrides system)"));
        assert!(compact.contains("├─ system:defaults (system)"));
        assert!(compact.contains("node (user, overrides system)"));
        assert!(compact.contains("#   cli (-p):"));
        assert!(compact.contains("pi (system)"));
        assert!(compact.contains("#   env (AGENTWRAP_PROFILES):"));
        assert!(compact.contains("#   cli overrides: --net none, -r ~/notes"));
        assert!(compact.contains("# Merge order: system:defaults ->"));
        // Verify multiline shell command stays readable block scalar
        assert!(compact.contains("shell: |"));
    }

    #[test]
    fn roundtrips_edge_cases_and_every_variant() {
        let mut paths = BTreeMap::new();
        paths.insert("/a".to_string(), PathRule::Read { missing: MissingPolicy::Skip });
        paths.insert("/b".to_string(), PathRule::Read { missing: MissingPolicy::Error });
        paths.insert("/c".to_string(), PathRule::Read { missing: MissingPolicy::Reserve(EntryKind::Dir) });
        paths.insert("/d".to_string(), PathRule::Read { missing: MissingPolicy::Reserve(EntryKind::File) });
        paths.insert("/e".to_string(), PathRule::Write { missing: WriteMissing::Skip });
        paths.insert("/f".to_string(), PathRule::Write { missing: WriteMissing::Error });
        paths.insert("/g".to_string(), PathRule::Deny { missing: MissingPolicy::Reserve(EntryKind::Dir) });
        paths.insert("/h".to_string(), PathRule::Deny { missing: MissingPolicy::Reserve(EntryKind::File) });
        paths.insert("/i".to_string(), PathRule::Deny { missing: MissingPolicy::Skip });
        paths.insert("/j".to_string(), PathRule::Deny { missing: MissingPolicy::Error });
        paths.insert(":workspace/**/*.env".to_string(), PathRule::Deny { missing: MissingPolicy::Skip });
        paths.insert("/k".to_string(), PathRule::Tmpfs { size: TmpfsSize::default() });
        paths.insert("/l".to_string(), PathRule::Tmpfs { size: TmpfsSize::Unlimited });
        paths.insert("/m".to_string(), PathRule::Ephemeral { name: MountName::parse("tmp").unwrap() });
        paths.insert("/n".to_string(), PathRule::Cache { name: MountName::parse("cargo").unwrap() });
        paths.insert("/dev/kvm".to_string(), PathRule::Dev { missing: WriteMissing::Skip });
        paths.insert("/dev/dri".to_string(), PathRule::Dev { missing: WriteMissing::Error });

        let mut vars = BTreeMap::new();
        vars.insert("V_PASS".to_string(), EnvVarSpec::Pass { required: false });
        vars.insert("V_PASS_REQ".to_string(), EnvVarSpec::Pass { required: true });
        vars.insert("V_DROP".to_string(), EnvVarSpec::Drop);
        vars.insert(
            "V_SET_WEIRD".to_string(),
            EnvVarSpec::Set {
                value: "true".to_string(),
                expand_tilde: false,
            },
        );
        vars.insert(
            "V_SET_TILDE".to_string(),
            EnvVarSpec::Set {
                value: "~/x: y # z".to_string(),
                expand_tilde: true,
            },
        );
        vars.insert(
            "V_SET_EMPTY".to_string(),
            EnvVarSpec::Set {
                value: "".to_string(),
                expand_tilde: false,
            },
        );
        vars.insert(
            "V_FILE_DEF".to_string(),
            EnvVarSpec::File {
                path: "~/.secret".to_string(),
                trim: true,
                required: true,
            },
        );
        vars.insert(
            "V_FILE_OPT".to_string(),
            EnvVarSpec::File {
                path: ":workspace/.tok".to_string(),
                trim: false,
                required: false,
            },
        );
        vars.insert(
            "V_CMD_TXT".to_string(),
            EnvVarSpec::CommandOutput {
                source: "c_txt".to_string(),
                key: None,
                required: true,
            },
        );
        vars.insert(
            "V_CMD_JSON".to_string(),
            EnvVarSpec::CommandOutput {
                source: "c_json".to_string(),
                key: Some("k".to_string()),
                required: false,
            },
        );

        let mut cmds = BTreeMap::new();
        cmds.insert(
            "c_txt".to_string(),
            CommandSpec {
                exec: CommandExec::Shell("echo hi\necho bye".to_string()),
                format: CommandFormat::Text,
                timeout_secs: 30,
                max_output_bytes: 65536,
            },
        );
        cmds.insert(
            "c_json".to_string(),
            CommandSpec {
                exec: CommandExec::Argv(vec!["tool".to_string(), "--flag".to_string(), "123".to_string()]),
                format: CommandFormat::Json,
                timeout_secs: 10,
                max_output_bytes: 4096,
            },
        );

        let policy = Policy {
            workspace: WorkspaceConfig {
                primary: WorkspacePrimary::Command("c_txt".to_string()),
                additional: vec!["~/other".to_string()],
            },
            filesystem: FilesystemConfig {
                glob_scan: crate::policy::GlobScanConfig {
                    max_depth: Some(4),
                    max_matches: 2048,
                },
                paths,
            },
            network: NetworkConfig {
                mode: NetworkMode::Host,
            },
            gpu: GpuConfig {
                mode: crate::policy::GpuMode::Render,
                device: GpuDeviceSelector::parse("0000:01:00.0").unwrap(),
                primary: GpuPrimarySelector::parse("discrete").unwrap(),
                if_missing: GpuMissing::Error,
                headless_gui: HeadlessGui::Command(vec![
                    "~/.local/bin/my-gui-init".to_string(),
                    "--flag".to_string(),
                ]),
            },
            audio: AudioConfig {
                mode: crate::policy::AudioMode::Virtual,
            },
            environment: EnvironmentConfig {
                path: vec!["~".to_string(), "/usr/bin".to_string()],
                env_files: vec![":workspace/.env".to_string()],
                variables: vars,
                commands: cmds,
            },
            protected_config_dirs: vec![],
        };

        let prov = PolicyProvenance {
            base_profile: ProfileTraceNode {
                requested: "defaults".to_string(),
                name: "defaults".to_string(),
                origin: ConfigOrigin::System,
                overrides_system: false,
                already_applied: false,
                extends: vec![],
            },
            cli_profiles: vec![],
            env_profiles: vec![],
            merge_order: vec!["defaults".to_string()],
            cli_overrides: vec![],
        };

        assert_roundtrip(&policy, &prov);
    }
}
