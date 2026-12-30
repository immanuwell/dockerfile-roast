use dockerfile_roast::{
    config, fixes, hadolint, hadolint_compat, invocation, linter, messages, output, recommend,
    repository, rules, shellcheck,
};
use rayon::prelude::*;
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process;

#[cfg(not(target_family = "wasm"))]
mod lsp;

use anyhow::{Context as _, Result};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use clap_complete::{generate, Shell};
use colored::*;

use config::{DroastConfig, PolicySettings, CONFIG_FILE_NAMES};
use linter::LintOptions;
use output::{print_findings, OutputFormat};
use rules::Severity;

const HELP_BANNER: &str = concat!(
    "\n\n",
    "  ██████╗ ██████╗  ██████╗  █████╗ ███████╗████████╗\n",
    "  ██╔══██╗██╔══██╗██╔═══██╗██╔══██╗██╔════╝╚══██╔══╝\n",
    "  ██║  ██║██████╔╝██║   ██║███████║███████╗   ██║\n",
    "  ██║  ██║██╔══██╗██║   ██║██╔══██║╚════██║   ██║\n",
    "  ██████╔╝██║  ██║╚██████╔╝██║  ██║███████║   ██║\n",
    "  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝   ╚═╝\n",
    "  Dockerfile linter with personality\n",
);
const HELP_BANNER_STYLE: &str = "\x1b[1;31m";
const RESET_STYLE: &str = "\x1b[0m";

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SeverityArg {
    Error,
    Warning,
    Info,
}

impl From<SeverityArg> for Severity {
    fn from(s: SeverityArg) -> Self {
        match s {
            SeverityArg::Error => Severity::Error,
            SeverityArg::Warning => Severity::Warning,
            SeverityArg::Info => Severity::Info,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ShellArg {
    Bash,
    Fish,
    Zsh,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ShellcheckModeArg {
    Off,
    Auto,
    Required,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EngineArg {
    Docker,
    Podman,
}

impl From<EngineArg> for repository::ContainerEngine {
    fn from(engine: EngineArg) -> Self {
        match engine {
            EngineArg::Docker => Self::Docker,
            EngineArg::Podman => Self::Podman,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SecurityBackendArg {
    Auto,
    Trivy,
    Grype,
}

impl From<SecurityBackendArg> for linter::SecurityBackend {
    fn from(b: SecurityBackendArg) -> Self {
        match b {
            SecurityBackendArg::Auto => Self::Auto,
            SecurityBackendArg::Trivy => Self::Trivy,
            SecurityBackendArg::Grype => Self::Grype,
        }
    }
}

impl From<ShellcheckModeArg> for shellcheck::Mode {
    fn from(mode: ShellcheckModeArg) -> Self {
        match mode {
            ShellcheckModeArg::Off => Self::Off,
            ShellcheckModeArg::Auto => Self::Auto,
            ShellcheckModeArg::Required => Self::Required,
        }
    }
}

impl From<ShellArg> for Shell {
    fn from(s: ShellArg) -> Self {
        match s {
            ShellArg::Bash => Shell::Bash,
            ShellArg::Fish => Shell::Fish,
            ShellArg::Zsh => Shell::Zsh,
        }
    }
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Show effective offline build invocations from Dockerfiles, Compose, and Bake
    Invocations {
        #[arg(value_name = "PATH")]
        paths: Vec<PathBuf>,
        /// Output format: terminal or json
        #[arg(short, long, default_value = "terminal")]
        format: String,
    },

    /// List safe deterministic fixes without changing files
    Fixes {
        #[arg(value_name = "FILE")]
        files: Vec<PathBuf>,
        /// Output format: terminal or json
        #[arg(short, long, default_value = "terminal")]
        format: String,
    },

    /// Generate shell completion scripts
    ///
    /// Usage examples:
    ///
    ///   bash:  source <(droast completion bash)
    ///   zsh:   droast completion zsh > ~/.zfunc/_droast
    ///   fish:  droast completion fish | source
    Completion {
        #[arg(value_enum)]
        shell: ShellArg,
    },

    /// Create a droast.toml config file in the current directory
    ///
    /// Generates a fully-commented template — every setting is present but
    /// disabled so the file has no effect until you uncomment what you need.
    /// Aborts if droast.toml or .droast.toml already exists.
    Init {
        /// Import settings from Hadolint YAML; without PATH uses .hadolint.yaml
        #[arg(long, value_name = "PATH", num_args = 0..=1, default_missing_value = ".hadolint.yaml")]
        from_hadolint: Option<PathBuf>,
    },

    /// Customize optional terminal messages for your user account or repository
    Messages {
        #[command(subcommand)]
        command: MessageCommands,
    },

    /// Suggest safer or slimmer base image alternatives for a Dockerfile
    Recommend {
        #[arg(value_name = "FILE")]
        files: Vec<PathBuf>,
        /// Show alternatives even for already-slim images
        #[arg(long)]
        show_all: bool,
    },

    /// Run the local editor language server over stdin and stdout
    #[cfg(not(target_family = "wasm"))]
    Lsp,
}

#[derive(Subcommand, Debug, Clone)]
enum MessageCommands {
    /// Create a small, editable message override file
    Init {
        /// Create .droast/messages.yaml in the current repository
        #[arg(long)]
        project: bool,
        /// Starter content: friendly or onboarding
        #[arg(long, value_name = "NAME")]
        preset: Option<String>,
    },
    /// Show the effective message and help link for one rule
    Show {
        #[arg(value_name = "RULE")]
        rule: String,
    },
    /// Print a complete YAML reference catalog to stdout
    Dump {
        /// Required to avoid accidentally printing a large catalog
        #[arg(long)]
        all: bool,
    },
    /// Validate a message override YAML file
    Validate {
        #[arg(value_name = "PATH")]
        path: PathBuf,
    },
}

#[derive(Parser, Debug)]
#[command(
    name = "droast",
    about = "Dockerfile linter with personality",
    long_about = "A Dockerfile linter that catches bad practices and roasts you about them.\n\
                  Think of it as a very opinionated senior engineer doing a code review.\n\n\
                  Project-level defaults can be set in droast.toml or .droast.toml (all fields optional):\n\n  \
                  skip = [\"DF012\", \"DF022\"]\n  \
                  min-severity = \"warning\"\n  \
                  no-roast = false\n  \
                  no-fail  = false\n  \
                  format   = \"terminal\"",
    version = env!("DROAST_VERSION"),
    author
)]
struct Cli {
    #[arg(value_name = "FILE")]
    files: Vec<PathBuf>,

    /// Load project configuration from this path instead of discovering droast.toml or .droast.toml
    #[arg(short = 'c', long, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Load optional terminal message overrides from this YAML file
    #[arg(long, global = true, value_name = "PATH")]
    messages: Option<PathBuf>,

    /// Apply a built-in preset: minimal, security, performance, production, or strict
    #[arg(long, value_name = "NAME")]
    preset: Option<String>,

    /// Run rules in these categories (comma-separated)
    #[arg(long, value_delimiter = ',', value_name = "CATEGORY")]
    category: Vec<String>,

    /// Skip rules in these categories (comma-separated)
    #[arg(long, value_delimiter = ',', value_name = "CATEGORY")]
    skip_category: Vec<String>,

    /// Output format (Hadolint format names are enabled in compatibility mode)
    #[arg(short, long, value_name = "FORMAT")]
    format: Option<String>,

    /// Apply safe deterministic fixes; optionally limit them to comma-separated rule IDs
    #[arg(long, value_name = "RULE,...", num_args = 0..=1, default_missing_value = "all", conflicts_with = "hadolint_compatible")]
    fix: Option<String>,

    /// Plan fixes without changing files
    #[arg(long, requires = "fix")]
    dry_run: bool,

    /// Accept Hadolint configuration, flags, environment variables, rule IDs, and output formats
    #[arg(long)]
    hadolint_compatible: bool,

    /// Print the complete Hadolint rule compatibility matrix
    #[arg(long, requires = "hadolint_compatible")]
    hadolint_compatibility_report: bool,

    /// Override the file path embedded in Hadolint-compatible reports
    #[arg(long, value_name = "PATH", requires = "hadolint_compatible")]
    file_path_in_report: Option<PathBuf>,

    /// Write Hadolint-compatible output to this file
    #[arg(
        short = 'o',
        long,
        value_name = "PATH",
        requires = "hadolint_compatible"
    )]
    output: Vec<PathBuf>,

    /// Do not colorize Hadolint-compatible terminal output
    #[arg(long, requires = "hadolint_compatible")]
    no_color: bool,

    /// Print effective Hadolint compatibility configuration to stderr
    #[arg(long, requires = "hadolint_compatible")]
    verbose: bool,

    /// Override a Hadolint rule to error severity
    #[arg(long, value_name = "RULE", requires = "hadolint_compatible")]
    error: Vec<String>,

    /// Override a Hadolint rule to warning severity
    #[arg(long, value_name = "RULE", requires = "hadolint_compatible")]
    warning: Vec<String>,

    /// Override a Hadolint rule to info severity
    #[arg(long, value_name = "RULE", requires = "hadolint_compatible")]
    info: Vec<String>,

    /// Override a Hadolint rule to style severity
    #[arg(long, value_name = "RULE", requires = "hadolint_compatible")]
    style: Vec<String>,

    /// Ignore a Hadolint rule (repeatable; CLI list replaces config ignored list)
    #[arg(long, value_name = "RULE", requires = "hadolint_compatible")]
    ignore: Vec<String>,

    /// Allow a registry in FROM instructions
    #[arg(long, value_name = "REGISTRY", requires = "hadolint_compatible")]
    trusted_registry: Vec<String>,

    /// Require a label and format, for example maintainer:text
    #[arg(long, value_name = "LABEL:FORMAT", requires = "hadolint_compatible")]
    require_label: Vec<String>,

    /// Reject labels not declared by --require-label or label-schema
    #[arg(long, requires = "hadolint_compatible")]
    strict_labels: bool,

    /// Disable `# hadolint ignore=...` pragmas
    #[arg(long, requires = "hadolint_compatible")]
    disable_ignore_pragma: bool,

    /// Hadolint failure threshold: error, warning, info, style, ignore, or none
    #[arg(
        short = 't',
        long,
        value_name = "THRESHOLD",
        requires = "hadolint_compatible"
    )]
    failure_threshold: Option<String>,

    /// Minimum severity to report [default: info] [possible values: info, warning, error]
    #[arg(short = 's', long, value_enum)]
    min_severity: Option<SeverityArg>,

    /// Exit unsuccessfully when a finding reaches this severity
    #[arg(long, value_enum)]
    fail_on: Option<SeverityArg>,

    /// Skip these comma-separated rule IDs
    #[arg(long, value_delimiter = ',', value_name = "RULE")]
    skip: Vec<String>,

    /// Run only these comma-separated rule IDs
    #[arg(long, value_delimiter = ',', value_name = "RULE")]
    only: Vec<String>,

    /// Show technical messages without roast text
    #[arg(long)]
    no_roast: bool,

    /// Check the effective build-context ignore file for every build context
    #[arg(long = "check-ignorefile", alias = "check-dockerignore", default_value_t = true, action = clap::ArgAction::Set)]
    check_dockerignore: bool,

    /// Check base images against endoflife.date (requires network access)
    #[arg(long, default_value_t = false)]
    check_eol: bool,

    /// Scan base images for CVEs with Trivy or Grype (requires the tool on PATH)
    #[arg(long, default_value_t = false)]
    security: bool,

    /// Security scanner to use: auto (tries Trivy then Grype), trivy, or grype
    #[arg(long, value_enum, default_value = "auto")]
    security_backend: SecurityBackendArg,

    /// Check Docker Hub image freshness: flag images not pushed in over 180 days
    #[arg(long, default_value_t = false)]
    check_stale: bool,

    /// Check whether digest-pinned images still resolve to the pinned digest
    #[arg(long, default_value_t = false)]
    check_fresh_digest: bool,

    /// Verify image signatures via cosign (requires cosign on PATH)
    #[arg(long, default_value_t = false)]
    verify_signatures: bool,

    /// Build-context conventions to use: docker or podman
    #[arg(long, value_enum)]
    engine: Option<EngineArg>,

    /// ShellCheck integration: off, auto, or required
    #[arg(long, value_enum)]
    shellcheck: Option<ShellcheckModeArg>,

    /// Always exit successfully after linting
    #[arg(long)]
    no_fail: bool,

    /// JSON baseline used to distinguish existing findings from new findings
    #[arg(long, value_name = "PATH")]
    baseline: Option<PathBuf>,

    /// Write all current findings to --baseline in the deterministic baseline format
    #[arg(long, requires = "baseline")]
    write_baseline: bool,

    /// Report only findings absent from --baseline
    #[arg(long, requires = "baseline", conflicts_with = "write_baseline")]
    only_new: bool,

    /// List rule IDs, severities, categories, and descriptions
    #[arg(long)]
    list_rules: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

fn main() -> Result<()> {
    let command = cli_command();
    // Hadolint assigns -v to version and -V to verbose, while clap's native
    // version flag uses -V. Translate only in compatibility mode so normal
    // droast invocations keep their established -V behavior.
    let mut args = std::env::args_os().collect::<Vec<_>>();
    normalize_fix_args(&mut args);
    let compatibility = args.iter().any(|arg| arg == "--hadolint-compatible");
    if compatibility {
        for arg in &mut args {
            if arg == "-V" {
                *arg = "--verbose".into();
            } else if arg == "-v" {
                *arg = "--version".into();
            }
        }
    }
    let cli = Cli::from_arg_matches(&command.get_matches_from(args))?;

    if cli.fix.is_some() && cli.command.is_some() {
        anyhow::bail!("--fix cannot be combined with a subcommand");
    }
    if cli.fix.is_some() && cli.list_rules {
        anyhow::bail!("--fix cannot be combined with --list-rules");
    }

    match &cli.command {
        Some(Commands::Completion { shell }) => {
            let mut completion_command = cli_command();
            generate(
                Shell::from(*shell),
                &mut completion_command,
                "droast",
                &mut io::stdout(),
            );
            return Ok(());
        }
        Some(Commands::Init { from_hadolint }) => {
            return cmd_init(from_hadolint.as_deref());
        }
        Some(Commands::Messages { command }) => {
            return cmd_messages(command.clone(), cli.messages.as_deref())
        }
        Some(Commands::Fixes { files, format }) => {
            return cmd_fixes(&cli, files, format);
        }
        Some(Commands::Invocations { paths, format }) => {
            return cmd_invocations(&cli, paths, format);
        }
        Some(Commands::Recommend { files, show_all }) => {
            return cmd_recommend(files, *show_all);
        }
        #[cfg(not(target_family = "wasm"))]
        Some(Commands::Lsp) => return lsp::run(&cli),
        None => {}
    }

    if cli.hadolint_compatible {
        let code = hadolint_compat::run(hadolint_compat::CliOptions {
            files: cli.files.clone(),
            config: cli.config.clone(),
            format: cli.format.clone(),
            outputs: cli.output.clone(),
            file_path_in_report: cli.file_path_in_report.clone(),
            no_fail: cli.no_fail,
            no_color: cli.no_color,
            verbose: cli.verbose,
            error: cli.error.clone(),
            warning: cli.warning.clone(),
            info: cli.info.clone(),
            style: cli.style.clone(),
            ignore: cli.ignore.clone(),
            trusted_registries: cli.trusted_registry.clone(),
            required_labels: cli.require_label.clone(),
            strict_labels: cli.strict_labels,
            disable_ignore_pragma: cli.disable_ignore_pragma,
            failure_threshold: cli.failure_threshold.clone(),
            report: cli.hadolint_compatibility_report,
        })?;
        if code != 0 {
            exit(code);
        }
        return Ok(());
    }

    let fix_rules = normalize_fix_request(&cli)?;

    if cli.list_rules {
        if cli.format.as_deref() == Some("json") {
            print_rule_list_json();
        } else {
            print_rule_list();
        }
        return Ok(());
    }

    // Load project config file, then merge CLI on top.
    // Priority: CLI flag > config file > built-in default.
    let cfg = match &cli.config {
        Some(path) => DroastConfig::load_from(path)?,
        None => DroastConfig::try_load()?,
    };
    let shellcheck_mode = cli
        .shellcheck
        .map(Into::into)
        .unwrap_or(shellcheck::Mode::parse(cfg.shellcheck.mode.as_deref())?);
    let engine = cli
        .engine
        .map(Into::into)
        .unwrap_or(repository::ContainerEngine::parse(
            cfg.workflow.engine.as_deref(),
        )?);

    let mut global_settings = cfg.settings.clone();
    if cli.preset.is_some() {
        global_settings.merge(config::preset_settings(cli.preset.as_deref())?);
    }

    let diff_format = cli.format.as_deref() == Some("diff");
    let format: OutputFormat = if diff_format {
        OutputFormat::Terminal
    } else {
        cli.format
            .as_deref()
            .map(parse_cli_format)
            .transpose()?
            .or_else(|| parse_format(global_settings.format.as_deref()))
            .unwrap_or(OutputFormat::Terminal)
    };

    // --no-roast on CLI always wins; config can also enable it.
    let no_roast = cli.no_roast || global_settings.no_roast.unwrap_or(false);

    // --no-fail on CLI always wins; config can also enable it.
    let no_fail = cli.no_fail || global_settings.no_fail.unwrap_or(false);
    // Message overrides are deliberately presentation-only. Machine formats
    // remain canonical and never load or render them.
    let message_overrides = if matches!(format, OutputFormat::Terminal | OutputFormat::Compact) {
        messages::MessageOverrides::load(cli.messages.as_deref())?
    } else {
        messages::MessageOverrides::default()
    };
    let baseline = if cli.write_baseline {
        None
    } else if let Some(path) = &cli.baseline {
        Some(dockerfile_roast::baseline::load(path)?)
    } else {
        None
    };

    let discovery = repository::discover(&cli.files, engine);
    for warning in &discovery.warnings {
        eprintln!("{} {}", "!".yellow(), warning);
    }
    let files = discovery.inputs;
    if files.is_empty() {
        eprintln!(
            "{} No Dockerfile(s) found. Pass a path or run in a directory that contains a Dockerfile.",
            "x".red().bold()
        );
        exit(1);
    }

    if let Some(selected_rules) = &fix_rules {
        validate_fix_cli(&cli, format, diff_format)?;
        let prepared = prepare_fixes(
            &files,
            &cfg,
            &cli,
            shellcheck_mode,
            engine,
            selected_rules,
            true,
        )?;
        if cli.dry_run {
            print_fix_preview(&prepared, format, diff_format)?;
            return Ok(());
        }
        apply_prepared_fixes(&prepared)?;
    } else if diff_format {
        anyhow::bail!("--format diff requires --fix --dry-run");
    }

    let mut any_error = false;
    let mut total_findings = 0usize;

    if matches!(format, OutputFormat::Sarif | OutputFormat::Json) {
        // Document formats collect all results and emit exactly one valid document.
        // Build per-file options sequentially (fast: config parsing only),
        // then lint all files in parallel to match hadolint throughput.
        let file_cfgs: Result<Vec<(config::PolicySettings, LintOptions, bool)>> = files
            .iter()
            .map(|file| -> Result<_> {
                let settings = effective_settings(&cfg, &cli, &file.dockerfile)?;
                let file_no_fail = cli.no_fail || settings.no_fail.unwrap_or(no_fail);
                let mut opts = lint_options(
                    &settings,
                    &cli,
                    shellcheck_mode,
                    &cfg.shellcheck.exclude,
                    engine,
                )?;
                opts.plan_fixes = true;
                Ok((settings, opts, file_no_fail))
            })
            .collect();
        let file_cfgs = file_cfgs?;

        let par_results: Vec<Result<linter::LintResult>> = file_cfgs
            .par_iter()
            .zip(files.par_iter())
            .map(|((_, opts, _), file)| lint_one(file, opts))
            .collect();

        let mut all_results: Vec<linter::LintResult> = Vec::new();
        for (lint_result, (settings, _, file_no_fail)) in
            par_results.into_iter().zip(file_cfgs.iter())
        {
            let file_no_fail = *file_no_fail;
            match lint_result {
                Ok(mut result) => {
                    let has_blocking_finding = result.findings.iter().any(|finding| {
                        finding.severity >= fail_on_threshold(settings, &cli)
                            && is_new_finding(baseline.as_ref(), &result.file, finding)
                    });
                    if has_blocking_finding && !file_no_fail {
                        any_error = true;
                    }
                    if cli.only_new {
                        let original_findings = result.findings.clone();
                        result.findings.retain(|finding| {
                            is_new_finding(baseline.as_ref(), &result.file, finding)
                        });
                        if let Some(plan) = &mut result.fix_plan {
                            fixes::retain_for_findings(plan, &original_findings, &result.findings);
                        }
                    }
                    all_results.push(result);
                }
                Err(e) => {
                    eprintln!("{} {}", "x".red().bold(), e);
                    any_error = true;
                }
            }
        }
        let pairs: Vec<(&str, &[rules::Finding])> = all_results
            .iter()
            .map(|r| (r.file.as_str(), r.findings.as_slice()))
            .collect();
        if cli.write_baseline {
            dockerfile_roast::baseline::write(
                cli.baseline.as_ref().expect("clap requires --baseline"),
                &pairs,
            )?;
        }
        if format == OutputFormat::Sarif {
            output::print_sarif_lint_results(&all_results);
        } else {
            output::print_json_lint_results(&all_results);
        }
    } else {
        // Build per-file options sequentially (fast: config parsing only),
        // then lint all files in parallel to match hadolint throughput.
        let file_cfgs: Result<Vec<(config::PolicySettings, LintOptions, bool, bool)>> = files
            .iter()
            .map(|file| -> Result<_> {
                let settings = effective_settings(&cfg, &cli, &file.dockerfile)?;
                let file_no_roast = cli.no_roast || settings.no_roast.unwrap_or(no_roast);
                let file_no_fail = cli.no_fail || settings.no_fail.unwrap_or(no_fail);
                let opts = lint_options(
                    &settings,
                    &cli,
                    shellcheck_mode,
                    &cfg.shellcheck.exclude,
                    engine,
                )?;
                Ok((settings, opts, file_no_roast, file_no_fail))
            })
            .collect();
        let file_cfgs = file_cfgs?;

        let results: Vec<Result<linter::LintResult>> = file_cfgs
            .par_iter()
            .zip(files.par_iter())
            .map(|((_, opts, _, _), file)| lint_one(file, opts))
            .collect();

        for (lint_result, (settings, _, file_no_roast, file_no_fail)) in
            results.into_iter().zip(file_cfgs.iter())
        {
            let file_no_roast = *file_no_roast;
            let file_no_fail = *file_no_fail;
            match lint_result {
                Ok(mut result) => {
                    let finding_count_before_filtering = result.findings.len();
                    let has_blocking_finding = result.findings.iter().any(|finding| {
                        finding.severity >= fail_on_threshold(settings, &cli)
                            && is_new_finding(baseline.as_ref(), &result.file, finding)
                    });
                    if has_blocking_finding && !file_no_fail {
                        any_error = true;
                    }
                    if cli.only_new {
                        result.findings.retain(|finding| {
                            is_new_finding(baseline.as_ref(), &result.file, finding)
                        });
                    }
                    total_findings += result.findings.len();
                    if cli.only_new
                        && finding_count_before_filtering > 0
                        && result.findings.is_empty()
                        && format == OutputFormat::Terminal
                    {
                        output::print_no_new_findings(&result.file);
                    } else {
                        print_findings(
                            &result.file,
                            &result.findings,
                            format,
                            file_no_roast,
                            &message_overrides,
                        );
                    }
                }
                Err(e) => {
                    eprintln!("{} {}", "x".red().bold(), e);
                    any_error = true;
                }
            }
        }
        if cli.write_baseline {
            // Terminal output is now parallel; re-lint using the already-built opts.
            let par_baseline: Vec<Result<linter::LintResult>> = file_cfgs
                .par_iter()
                .zip(files.par_iter())
                .map(|((_, opts, _, _), file)| lint_one(file, opts))
                .collect();
            let baseline_results: Result<Vec<_>> = par_baseline.into_iter().collect();
            let baseline_results = baseline_results?;
            let pairs = baseline_results
                .iter()
                .map(|result| (result.file.as_str(), result.findings.as_slice()))
                .collect::<Vec<_>>();
            dockerfile_roast::baseline::write(
                cli.baseline.as_ref().expect("clap requires --baseline"),
                &pairs,
            )?;
        }
        if files.len() > 1 && format == OutputFormat::Terminal {
            println!(
                "  {} Linted {} file(s), {} total finding(s)\n",
                "-".dimmed(),
                files.len(),
                total_findings
            );
        }
    }

    if any_error && !no_fail {
        exit(1);
    }
    Ok(())
}

fn cli_command() -> clap::Command {
    Cli::command()
        .color(clap::ColorChoice::Always)
        .before_long_help(format!("{HELP_BANNER_STYLE}{HELP_BANNER}{RESET_STYLE}"))
}

fn is_new_finding(
    baseline: Option<&std::collections::BTreeSet<String>>,
    file: &str,
    finding: &rules::Finding,
) -> bool {
    !baseline.is_some_and(|known| dockerfile_roast::baseline::contains(known, file, finding))
}

fn effective_settings(
    config: &DroastConfig,
    cli: &Cli,
    path: &std::path::Path,
) -> anyhow::Result<PolicySettings> {
    let mut settings = config.effective_for(path)?;
    if cli.preset.is_some() {
        settings.merge(config::preset_settings(cli.preset.as_deref())?);
    }
    if !cli.category.is_empty() {
        settings.categories = Some(cli.category.clone());
    }
    if !cli.skip_category.is_empty() {
        let mut categories = settings.skip_categories.take().unwrap_or_default();
        for category in &cli.skip_category {
            if !categories
                .iter()
                .any(|current| current.eq_ignore_ascii_case(category))
            {
                categories.push(category.clone());
            }
        }
        settings.skip_categories = Some(categories);
    }
    settings.validate("effective CLI configuration")?;
    Ok(settings)
}

fn lint_options(
    settings: &PolicySettings,
    cli: &Cli,
    shellcheck_mode: shellcheck::Mode,
    shellcheck_exclude: &[String],
    engine: repository::ContainerEngine,
) -> anyhow::Result<LintOptions> {
    let known_rules = rules::all_rules()
        .into_iter()
        .map(|rule| rule.id)
        .collect::<std::collections::HashSet<_>>();
    for rule in cli.skip.iter().chain(&cli.only) {
        let normalized = rule.to_ascii_uppercase();
        if !known_rules.contains(normalized.as_str()) {
            anyhow::bail!("Unknown rule ID '{}' on the command line", rule);
        }
    }
    let mut skip = settings.skip.clone().unwrap_or_default();
    for rule in &cli.skip {
        if !skip
            .iter()
            .any(|current| current.eq_ignore_ascii_case(rule))
        {
            skip.push(rule.to_ascii_uppercase());
        }
    }
    let severity_overrides = settings
        .severity_overrides
        .iter()
        .map(|(rule, severity)| {
            parse_severity(Some(severity))
                .map(|severity| (rule.to_ascii_uppercase(), severity))
                .ok_or_else(|| anyhow::anyhow!("Invalid severity override for {rule}"))
        })
        .collect::<anyhow::Result<std::collections::BTreeMap<_, _>>>()?;

    Ok(LintOptions {
        skip_rules: skip,
        only_rules: cli
            .only
            .iter()
            .map(|rule| rule.to_ascii_uppercase())
            .collect(),
        min_severity: cli
            .min_severity
            .map(Into::into)
            .or_else(|| parse_severity(settings.min_severity.as_deref()))
            .unwrap_or(Severity::Info),
        check_dockerignore: cli.check_dockerignore,
        engine,
        severity_overrides,
        categories: settings.categories.clone().unwrap_or_default(),
        skip_categories: settings.skip_categories.clone().unwrap_or_default(),
        inline_suppressions: settings.inline_suppressions.unwrap_or(true),
        require_suppression_reason: settings.require_suppression_reason.unwrap_or(false),
        suppression_reason_pattern: settings.suppression_reason_pattern.clone(),
        require_suppression_expiration: settings.require_suppression_expiration.unwrap_or(false),
        max_suppression_days: settings.max_suppression_days,
        report_unused_suppressions: settings.report_unused_suppressions.unwrap_or(false),
        approved_registries: settings.approved_registries.clone(),
        approved_base_images: settings.approved_base_images.clone(),
        required_labels: settings.required_labels.clone(),
        strict_labels: settings.strict_labels.unwrap_or(false),
        shellcheck_mode,
        shellcheck_exclude: shellcheck_exclude
            .iter()
            .map(|code| code.to_ascii_uppercase())
            .collect(),
        plan_fixes: false,
        check_eol: cli.check_eol,
        check_security: cli.security,
        security_backend: cli.security_backend.into(),
        check_stale: cli.check_stale,
        check_fresh_digest: cli.check_fresh_digest,
        verify_signatures: cli.verify_signatures,
    })
}

fn cmd_init(from_hadolint: Option<&std::path::Path>) -> Result<()> {
    if let Some(existing) = CONFIG_FILE_NAMES
        .iter()
        .map(std::path::Path::new)
        .find(|path| path.exists())
    {
        anyhow::bail!(
            "{} already exists. Remove it first if you want a fresh template.",
            existing.display()
        );
    }
    let path = std::path::Path::new("droast.toml");
    if let Some(source) = from_hadolint {
        let imported = hadolint::import_config(source)?;
        std::fs::write(path, imported.config)?;
        println!(
            "{} Created droast.toml from {}",
            "✓".green().bold(),
            source.display()
        );
        println!(
            "  Imported {} Hadolint rule alias(es).",
            imported.imported_rules
        );
        if !imported.unmapped_rules.is_empty() {
            eprintln!(
                "! No droast alias for Hadolint rule(s): {}",
                imported.unmapped_rules.join(", ")
            );
        }
        if !imported.unmapped_settings.is_empty() {
            eprintln!(
                "! No equivalent droast setting for: {}",
                imported.unmapped_settings.join(", ")
            );
        }
    } else {
        std::fs::write(path, CONFIG_TEMPLATE)?;
        println!("{} Created droast.toml", "✓".green().bold());
        println!("  All settings are commented out — uncomment what you need.");
    }
    Ok(())
}

fn cmd_messages(command: MessageCommands, explicit: Option<&std::path::Path>) -> Result<()> {
    match command {
        MessageCommands::Init { project, preset } => {
            let path = if project {
                messages::project_init_path()?
            } else {
                messages::user_messages_path()
            };
            if path.exists() {
                anyhow::bail!(
                    "{} already exists. Edit it, or choose a different location with --messages.",
                    path.display()
                );
            }
            let template = messages::template(preset.as_deref())?;
            let parent = path.parent().expect("message path has a parent");
            std::fs::create_dir_all(parent)?;
            std::fs::write(&path, template)?;
            println!("{} Created {}", "✓".green().bold(), path.display());
            println!("  Edit it, then run droast again. Changes apply on every invocation.");
        }
        MessageCommands::Show { rule } => {
            let id = rule.to_ascii_uppercase();
            let rule = rules::all_rules()
                .into_iter()
                .find(|candidate| candidate.id == id)
                .ok_or_else(|| anyhow::anyhow!("Unknown rule ID '{}'", rule))?;
            let overrides = messages::MessageOverrides::load(explicit)?;
            println!(
                "{} {} — {}",
                rule.id.bold(),
                rule.severity,
                rule.description
            );
            println!("Mode: {}", overrides.mode);
            if let Some(custom) = overrides.get(rule.id) {
                println!("Message: {}", custom.message);
                if let Some(help) = &custom.help {
                    println!("Help: {help}");
                }
            } else {
                println!("No custom message is active for {}.", rule.id);
            }
        }
        MessageCommands::Dump { all } => {
            if !all {
                anyhow::bail!("Use `droast messages dump --all` to print the reference catalog.");
            }
            print!("{}", messages::reference_yaml());
        }
        MessageCommands::Validate { path } => {
            let overrides = messages::MessageOverrides::load_file(&path)?;
            println!(
                "{} {} is valid ({} rule override(s), {} mode).",
                "✓".green().bold(),
                path.display(),
                overrides.rules.len(),
                overrides.mode
            );
        }
    }
    Ok(())
}

const CONFIG_TEMPLATE: &str = r#"# droast.toml - optional project and organization policy
# https://github.com/immanuwell/dockerfile-roast
# Rename this file to .droast.toml to hide it; droast discovers either name.
#
# All settings are optional and commented out by default.
# This file has no effect until you uncomment a line.
# CLI flags always take precedence over values set here.

# Inherit one or more local policy files. Relative paths start here.
# extends = [".config/company-droast.toml"]

# Built-in presets: minimal | security | performance | production | strict
# Explicit settings below override preset defaults.
# preset = "production"

# Rules and severity
# skip = ["DF012", "DF022"]
# min-severity = "info"
# fail-on = "error" # info | warning | error
# categories = ["security", "supply-chain"]
# skip-categories = ["maintainability"]

# Optional ShellCheck bridge. `auto` runs an installed `shellcheck` when it is
# available; `required` turns a missing or failed executable into SC0000.
# [shellcheck]
# mode = "auto" # off | auto | required
# exclude = ["SC2086"]

# Build-context conventions. Podman mode prefers .containerignore over
# .dockerignore and enables Quadlet and kube-play Containerfile discovery.
# [workflow]
# engine = "podman" # docker (default) | podman

# Governed inline suppressions
# Syntax:
#   # droast ignore=DF001 reason="migration" expires=2026-09-30
#   # droast global ignore=DF020 reason="runtime user" expires=2026-09-30
# inline-suppressions = true
# require-suppression-reason = false
# suppression-reason-pattern = "^(SEC|PLAT)-[0-9]+ .+$"
# require-suppression-expiration = false
# max-suppression-days = 90
# report-unused-suppressions = false

# Supply-chain allowlists support glob patterns.
# approved-registries = ["docker.io", "ghcr.io", "registry.example.com"]
# extend-approved-registries = ["mirror.example.com"]
# approved-base-images = ["alpine:3.*", "ghcr.io/example/runtime@sha256:*"]
# extend-approved-base-images = ["ghcr.io/example/extra-runtime@sha256:*"]

# Output and behavior
# format = "terminal"
# no-roast = false
# no-fail = false

# Image label schema
# strict-labels = false
#
# [severity-overrides]
# DF013 = "error"
# DF033 = "warning"
#
# [required-labels]
# "org.opencontainers.image.source" = "url"
# "org.opencontainers.image.version" = "semver"
# "org.opencontainers.image.revision" = "hash"
# "org.opencontainers.image.licenses" = "spdx"

# Path-specific policy. Matching blocks are applied in order.
# [[overrides]]
# paths = ["services/**/Dockerfile", "services/**/*.Dockerfile"]
# preset = "strict"
# skip = ["DF012"]
#
# [overrides.severity-overrides]
# DF020 = "error"
"#;

fn parse_format(s: Option<&str>) -> Option<OutputFormat> {
    match s? {
        "terminal" => Some(OutputFormat::Terminal),
        "json" => Some(OutputFormat::Json),
        "github" => Some(OutputFormat::Github),
        "compact" => Some(OutputFormat::Compact),
        "sarif" => Some(OutputFormat::Sarif),
        other => {
            eprintln!(
                "{} config: unknown format {:?}, ignoring",
                "!".yellow(),
                other
            );
            None
        }
    }
}

fn parse_cli_format(value: &str) -> anyhow::Result<OutputFormat> {
    value.parse().map_err(anyhow::Error::msg)
}

fn parse_severity(s: Option<&str>) -> Option<Severity> {
    match s? {
        "info" => Some(Severity::Info),
        "warning" => Some(Severity::Warning),
        "error" => Some(Severity::Error),
        other => {
            eprintln!(
                "{} config: unknown min-severity {:?}, ignoring",
                "!".yellow(),
                other
            );
            None
        }
    }
}

fn fail_on_threshold(settings: &PolicySettings, cli: &Cli) -> Severity {
    cli.fail_on
        .map(Into::into)
        .or_else(|| parse_severity(settings.fail_on.as_deref()))
        .unwrap_or(Severity::Error)
}

/// Flush stdout+stderr then exit.
/// `process::exit()` is a hard exit that skips destructors — including the
/// `BufWriter` that wraps stdout — so any buffered output (e.g. JSON) would
/// be silently discarded without this flush.
fn exit(code: i32) -> ! {
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
    process::exit(code);
}

/// Lint a single file path or `-` (stdin).
fn lint_one(
    input: &repository::BuildInput,
    opts: &linter::LintOptions,
) -> anyhow::Result<linter::LintResult> {
    if input.dockerfile == std::path::Path::new("-") {
        let mut content = String::new();
        std::io::stdin()
            .read_to_string(&mut content)
            .map_err(|e| anyhow::anyhow!("Failed to read stdin: {e}"))?;
        Ok(linter::lint_content(&content, "<stdin>", opts))
    } else {
        linter::lint_file_with_context(&input.dockerfile, &input.context, opts)
    }
}

#[derive(Debug)]
struct PreparedFixes {
    path: PathBuf,
    source: String,
    plan: fixes::FixPlan,
}

fn cmd_invocations(cli: &Cli, paths: &[PathBuf], format: &str) -> anyhow::Result<()> {
    if !matches!(format, "terminal" | "json") {
        anyhow::bail!("droast invocations supports terminal or json output; got '{format}'");
    }
    let cfg = match &cli.config {
        Some(path) => DroastConfig::load_from(path)?,
        None => DroastConfig::try_load()?,
    };
    let engine = cli
        .engine
        .map(Into::into)
        .unwrap_or(repository::ContainerEngine::parse(
            cfg.workflow.engine.as_deref(),
        )?);
    let document = invocation::discover(paths, engine);
    if format == "json" {
        println!("{}", serde_json::to_string_pretty(&document)?);
        return Ok(());
    }
    for warning in &document.warnings {
        eprintln!("{} {}", "!".yellow(), warning);
    }
    if document.invocations.is_empty() {
        println!("No build invocations found.");
        return Ok(());
    }
    for invocation in &document.invocations {
        let name = invocation.origin.name.as_deref().unwrap_or("direct");
        println!("{}  {:?} {}", invocation.id, invocation.origin.kind, name);
        println!(
            "  Defined at: {} ({})",
            invocation.origin.location.source, invocation.origin.location.path
        );
        println!(
            "  Dockerfile: {}",
            display_effective(&invocation.dockerfile)
        );
        println!("  Context:    {}", display_effective(&invocation.context));
        if let Some(target) = &invocation.target {
            println!("  Target:     {}", display_effective(target));
        }
        if !invocation.platforms.is_empty() {
            println!(
                "  Platforms:  {}",
                invocation
                    .platforms
                    .iter()
                    .map(display_effective)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        for (key, value) in &invocation.build_args {
            println!("  Arg {key}: {}", display_effective(value));
        }
        for (key, value) in &invocation.named_contexts {
            println!("  Context {key}: {}", display_effective(value));
        }
        print_effective_list("Cache from", &invocation.cache_from);
        print_effective_list("Cache to", &invocation.cache_to);
        print_effective_list("Exporter", &invocation.exporters);
        print_effective_list("Attestation", &invocation.attestations);
        for secret in &invocation.secrets {
            println!(
                "  Secret:     {}{}",
                display_effective(&secret.id),
                secret
                    .target
                    .as_ref()
                    .map(|target| format!(" -> {}", display_effective(target)))
                    .unwrap_or_default()
            );
        }
        for ssh in &invocation.ssh {
            println!(
                "  SSH:        {}{}",
                display_effective(&ssh.id),
                ssh.target
                    .as_ref()
                    .map(|target| format!(" -> {}", display_effective(target)))
                    .unwrap_or_default()
            );
        }
        println!(
            "  Ignore:     {}",
            display_effective(&invocation.effective_ignore_file)
        );
    }
    Ok(())
}

fn print_effective_list(label: &str, values: &[invocation::EffectiveValue]) {
    for value in values {
        println!("  {label}: {}", display_effective(value));
    }
}

fn display_effective(value: &invocation::EffectiveValue) -> String {
    value
        .value
        .clone()
        .or_else(|| {
            value
                .expression
                .as_ref()
                .map(|expression| format!("<{:?}: {expression}>", value.state))
        })
        .unwrap_or_else(|| format!("<{:?}>", value.state))
}

fn cmd_fixes(cli: &Cli, paths: &[PathBuf], format: &str) -> anyhow::Result<()> {
    if !matches!(format, "terminal" | "json") {
        anyhow::bail!("droast fixes supports terminal or json output; got '{format}'");
    }
    let cfg = match &cli.config {
        Some(path) => DroastConfig::load_from(path)?,
        None => DroastConfig::try_load()?,
    };
    let shellcheck_mode = cli
        .shellcheck
        .map(Into::into)
        .unwrap_or(shellcheck::Mode::parse(cfg.shellcheck.mode.as_deref())?);
    let engine = cli
        .engine
        .map(Into::into)
        .unwrap_or(repository::ContainerEngine::parse(
            cfg.workflow.engine.as_deref(),
        )?);
    let discovery = repository::discover(paths, engine);
    for warning in &discovery.warnings {
        eprintln!("{} {}", "!".yellow(), warning);
    }
    if discovery.inputs.is_empty() {
        anyhow::bail!("No Dockerfile(s) found");
    }
    let prepared = prepare_fixes(
        &discovery.inputs,
        &cfg,
        cli,
        shellcheck_mode,
        engine,
        &HashSet::new(),
        false,
    )?;
    if format == "json" {
        if let [item] = prepared.as_slice() {
            println!("{}", serde_json::to_string_pretty(&item.plan)?);
        } else {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &prepared.iter().map(|item| &item.plan).collect::<Vec<_>>()
                )?
            );
        }
        return Ok(());
    }

    for item in &prepared {
        if item.plan.fixes.is_empty() {
            println!("{}: no safe fixes available", item.path.display());
            continue;
        }
        for fix in &item.plan.fixes {
            let location = fix.edits.first().map_or_else(
                || item.path.display().to_string(),
                |edit| {
                    format!(
                        "{}:{}:{}",
                        item.path.display(),
                        edit.start.line,
                        edit.start.column
                    )
                },
            );
            println!(
                "{location}: {} [{}] {}",
                fix.rule,
                serde_json::to_value(fix.applicability)?
                    .as_str()
                    .unwrap_or("safe"),
                fix.title
            );
        }
    }
    Ok(())
}

fn normalize_fix_request(cli: &Cli) -> anyhow::Result<Option<HashSet<String>>> {
    let Some(value) = cli.fix.clone() else {
        return Ok(None);
    };
    if value == "all" {
        return Ok(Some(HashSet::new()));
    }

    let rules = value
        .split(',')
        .map(str::trim)
        .filter(|rule| !rule.is_empty())
        .map(str::to_ascii_uppercase)
        .collect::<HashSet<_>>();
    if rules.is_empty() {
        anyhow::bail!("--fix requires at least one rule ID when a value is supplied");
    }
    for rule in &rules {
        if !fixes::SAFE_FIX_RULES.contains(&rule.as_str()) {
            anyhow::bail!(
                "Rule '{}' has no safe deterministic fixer; available fixers: {}",
                rule,
                fixes::SAFE_FIX_RULES.join(", ")
            );
        }
    }
    Ok(Some(rules))
}

/// clap cannot distinguish the optional value in `--fix [RULE,...]` from the
/// first positional path. A non-rule token after `--fix` is unambiguously a
/// path, so make the implicit `all` value explicit before argument parsing.
fn normalize_fix_args(args: &mut [std::ffi::OsString]) {
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--fix" {
            let next_is_path = match args.get(index + 1) {
                Some(argument) => match argument.to_str() {
                    Some(argument) => !argument.starts_with('-') && !looks_like_rule_list(argument),
                    None => true,
                },
                None => false,
            };
            if next_is_path {
                args[index] = "--fix=all".into();
            }
        }
        index += 1;
    }
}

fn looks_like_rule_list(value: &str) -> bool {
    value.split(',').all(|value| {
        let bytes = value.trim().as_bytes();
        bytes.len() == 5
            && bytes[..2].iter().all(u8::is_ascii_alphabetic)
            && bytes[2..].iter().all(u8::is_ascii_digit)
    })
}

fn validate_fix_cli(cli: &Cli, format: OutputFormat, diff_format: bool) -> anyhow::Result<()> {
    if cli.baseline.is_some() || cli.write_baseline || cli.only_new {
        anyhow::bail!("--fix cannot be combined with baseline operations");
    }
    if cli
        .files
        .iter()
        .any(|path| path == std::path::Path::new("-"))
    {
        anyhow::bail!("--fix cannot rewrite stdin; pass a regular Dockerfile path");
    }
    for path in &cli.files {
        if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            anyhow::bail!(
                "Refusing to rewrite symlink '{}'; pass the resolved file explicitly",
                path.display()
            );
        }
    }
    if diff_format && !cli.dry_run {
        anyhow::bail!("--format diff requires --fix --dry-run");
    }
    if cli.dry_run
        && matches!(
            format,
            OutputFormat::Github | OutputFormat::Compact | OutputFormat::Sarif
        )
    {
        anyhow::bail!(
            "--fix --dry-run supports terminal, diff, or json output; got {:?}",
            format
        );
    }
    Ok(())
}

fn prepare_fixes(
    inputs: &[repository::BuildInput],
    config: &DroastConfig,
    cli: &Cli,
    shellcheck_mode: shellcheck::Mode,
    engine: repository::ContainerEngine,
    selected_rules: &HashSet<String>,
    require_rewrite_target: bool,
) -> anyhow::Result<Vec<PreparedFixes>> {
    let mut seen = HashSet::new();
    let mut prepared = Vec::new();
    for input in inputs {
        if !seen.insert(input.dockerfile.clone()) {
            continue;
        }
        if require_rewrite_target {
            fixes::validate_rewrite_target(&input.dockerfile)?;
        }
        let source = std::fs::read_to_string(&input.dockerfile).map_err(|error| {
            anyhow::anyhow!("Failed to read '{}': {error}", input.dockerfile.display())
        })?;
        let settings = effective_settings(config, cli, &input.dockerfile)?;
        let opts = lint_options(
            &settings,
            cli,
            shellcheck_mode,
            &config.shellcheck.exclude,
            engine,
        )?;
        let filename = input.dockerfile.display().to_string();
        let result = linter::lint_content(&source, &filename, &opts);
        let plan = fixes::plan(&filename, &source, &result.findings, selected_rules)?;
        prepared.push(PreparedFixes {
            path: input.dockerfile.clone(),
            source,
            plan,
        });
    }
    Ok(prepared)
}

fn print_fix_preview(
    prepared: &[PreparedFixes],
    format: OutputFormat,
    diff_format: bool,
) -> anyhow::Result<()> {
    if diff_format {
        for item in prepared {
            let applied = fixes::apply(&item.source, &item.plan)?;
            print!(
                "{}",
                fixes::unified_diff(&item.plan.file, &item.source, &applied.content)
            );
        }
        return Ok(());
    }
    match format {
        OutputFormat::Json => {
            if let [item] = prepared {
                println!("{}", serde_json::to_string_pretty(&item.plan)?);
            } else {
                let plans = prepared.iter().map(|item| &item.plan).collect::<Vec<_>>();
                println!("{}", serde_json::to_string_pretty(&plans)?);
            }
        }
        OutputFormat::Terminal => {
            for item in prepared {
                println!(
                    "{}: {} safe fix(es), {} edit(s) would be applied",
                    item.path.display(),
                    item.plan.fixes.len(),
                    item.plan.edit_count()
                );
            }
        }
        _ => unreachable!("unsupported fix preview format was validated earlier"),
    }
    Ok(())
}

fn apply_prepared_fixes(prepared: &[PreparedFixes]) -> anyhow::Result<()> {
    for item in prepared {
        let applied = fixes::apply_file(&item.path, &item.plan)?;
        if applied.edit_count > 0 {
            eprintln!(
                "Applied {} safe fix(es) ({} edit(s)) to {}",
                applied.fix_count,
                applied.edit_count,
                item.path.display()
            );
        }
    }
    Ok(())
}

fn print_rule_list() {
    println!("\n  {}\n", "Available Rules".bold().underline());
    println!(
        "  {:<8} {:<8} {:<34} {}",
        "ID".bold(),
        "SEVERITY".bold(),
        "CATEGORIES".bold(),
        "DESCRIPTION".bold()
    );
    println!("  {}", "─".repeat(118));
    for rule in rules::all_rules() {
        let sev = match rule.severity {
            rules::Severity::Error => "ERROR".red().bold(),
            rules::Severity::Warning => "WARN ".yellow().bold(),
            rules::Severity::Info => "INFO ".cyan(),
        };
        println!(
            "  {:<8} {} {:<34} {}",
            rule.id.cyan(),
            sev,
            rule.categories().join(","),
            rule.description
        );
    }
    println!();
    println!("  Use --skip DF001,DF002 to suppress specific rules.");
    println!("  Use --only DF001,DF002 to run only specific rules.");
    println!("  Use --min-severity warning to hide INFO findings.\n");
}

fn print_rule_list_json() {
    let rules: Vec<_> = rules::all_rules()
        .into_iter()
        .map(|rule| {
            serde_json::json!({
                "id": rule.id,
                "severity": rule.severity.to_string(),
                "description": rule.description,
                "categories": rule.categories(),
            })
        })
        .collect();

    println!(
        "{}",
        serde_json::to_string_pretty(&rules).expect("rule metadata is serializable")
    );
}

fn cmd_recommend(files: &[PathBuf], show_all: bool) -> anyhow::Result<()> {
    let paths: Vec<PathBuf> = if files.is_empty() {
        // Default: look for Dockerfile in current directory
        let df = PathBuf::from("Dockerfile");
        if df.exists() {
            vec![df]
        } else {
            anyhow::bail!("No Dockerfile found. Pass a file path or run from a directory containing a Dockerfile.");
        }
    } else {
        files.to_vec()
    };

    let opts = recommend::RecommendOptions { show_all };
    let mut any = false;

    for path in &paths {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read '{}'", path.display()))?;
        let report = recommend::recommend(&content, &opts);

        if report.entries.is_empty() {
            println!(
                "{} {} — no recommendations (image choices look good)",
                "✓".green().bold(),
                path.display()
            );
            continue;
        }

        println!(
            "{} {}",
            "→".cyan().bold(),
            path.display()
        );
        for entry in &report.entries {
            let stage = if entry.is_runtime {
                " (runtime stage)".to_string()
            } else {
                " (build stage)".to_string()
            };
            println!(
                "\n  {} line {}{}: {}",
                "FROM".cyan(),
                entry.line,
                stage,
                entry.image.bold()
            );
            for alt in &entry.alternatives {
                println!(
                    "    {} {}",
                    "→".yellow(),
                    alt.image.green()
                );
                println!("      {}", alt.reason);
            }
        }
        println!();
        any = true;
    }

    if any {
        Ok(())
    } else {
        Ok(())
    }
}
