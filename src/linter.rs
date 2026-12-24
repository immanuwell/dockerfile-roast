//! Top-level linting orchestration.

use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use crate::fixes::{self, FixPlan};
use crate::parser;
use crate::repository::{self, ContainerEngine, DockerignoreProblem};
use crate::rules::{self, Finding, Severity};
use crate::shellcheck;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum SecurityBackend {
    #[default]
    Auto,
    Trivy,
    Grype,
}

pub struct LintOptions {
    pub skip_rules: Vec<String>,
    /// When non-empty, only rules whose IDs appear in this list are run.
    pub only_rules: Vec<String>,
    pub min_severity: Severity,
    pub check_dockerignore: bool,
    pub engine: ContainerEngine,
    pub severity_overrides: BTreeMap<String, Severity>,
    pub categories: Vec<String>,
    pub skip_categories: Vec<String>,
    pub inline_suppressions: bool,
    pub require_suppression_reason: bool,
    pub suppression_reason_pattern: Option<String>,
    pub require_suppression_expiration: bool,
    pub max_suppression_days: Option<u64>,
    pub report_unused_suppressions: bool,
    pub approved_registries: Option<Vec<String>>,
    pub approved_base_images: Option<Vec<String>>,
    pub required_labels: BTreeMap<String, String>,
    pub strict_labels: bool,
    pub shellcheck_mode: shellcheck::Mode,
    pub shellcheck_exclude: Vec<String>,
    pub plan_fixes: bool,
    pub check_eol: bool,
    pub check_security: bool,
    pub security_backend: SecurityBackend,
    pub check_stale: bool,
    pub check_fresh_digest: bool,
    pub verify_signatures: bool,
}

impl Default for LintOptions {
    fn default() -> Self {
        Self {
            skip_rules: Vec::new(),
            only_rules: Vec::new(),
            min_severity: Severity::Info,
            check_dockerignore: true,
            engine: ContainerEngine::Docker,
            severity_overrides: BTreeMap::new(),
            categories: Vec::new(),
            skip_categories: Vec::new(),
            inline_suppressions: true,
            require_suppression_reason: false,
            suppression_reason_pattern: None,
            require_suppression_expiration: false,
            max_suppression_days: None,
            report_unused_suppressions: false,
            approved_registries: None,
            approved_base_images: None,
            required_labels: BTreeMap::new(),
            strict_labels: false,
            shellcheck_mode: shellcheck::Mode::Off,
            shellcheck_exclude: Vec::new(),
            plan_fixes: false,
            check_eol: false,
            check_security: false,
            security_backend: SecurityBackend::Auto,
            check_stale: false,
            check_fresh_digest: false,
            verify_signatures: false,
        }
    }
}

pub struct LintResult {
    pub file: String,
    pub findings: Vec<Finding>,
    /// Safe, deterministic fixes associated with the finalized findings.
    pub fix_plan: Option<FixPlan>,
}

/// Lint Dockerfile content that has already been read into a string.
///
/// `filename` is used only for display and for locating `.dockerignore`.
/// Pass `"<stdin>"` when linting content read from standard input.
pub fn lint_content(content: &str, filename: &str, opts: &LintOptions) -> LintResult {
    let mut result = lint_content_without_context(content, filename, opts);
    if opts.check_dockerignore && rule_id_enabled(opts, "DF033") {
        let context = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
        let stdin_marker = context.join(".droast-stdin");
        add_ignorefile_finding(&mut result, &stdin_marker, &context, opts);
    }
    if opts.check_eol {
        add_eol_findings(&mut result, content, opts);
    }
    if opts.check_security {
        add_trivy_findings(&mut result, content, opts);
    }
    if opts.check_stale {
        add_staleness_findings(&mut result, content, opts);
    }
    if opts.check_fresh_digest {
        add_digest_freshness_findings(&mut result, content, opts);
    }
    if opts.verify_signatures {
        add_signature_findings(&mut result, content, opts);
    }
    finalize_findings(content, &mut result.findings, opts);
    if opts.plan_fixes {
        result.fix_plan = fixes::plan(
            filename,
            content,
            &result.findings,
            &std::collections::HashSet::new(),
        )
        .ok();
    }
    result
}

fn lint_content_without_context(content: &str, filename: &str, opts: &LintOptions) -> LintResult {
    let instructions = parser::parse(content);
    let mut findings: Vec<Finding> = Vec::new();

    for rule in rules::all_rules() {
        if !rule_enabled(opts, &rule) {
            continue;
        }
        // DF065 is an organization policy, not a universal registry opinion.
        // policy::configured_findings emits it only when approved-registries
        // has been explicitly configured.
        if rule.id == "DF065" {
            continue;
        }
        let rule_findings = (rule.func)(&instructions, content);
        findings.extend(rule_findings);
    }

    findings.extend(crate::policy::configured_findings(&instructions, opts));
    findings.extend(podman_workflow_findings(filename, opts));
    if opts.only_rules.is_empty() {
        findings.extend(shellcheck::lint(
            content,
            &instructions,
            opts.shellcheck_mode,
            &opts.shellcheck_exclude,
        ));
    }

    LintResult {
        file: filename.to_string(),
        findings,
        fix_plan: None,
    }
}

fn podman_workflow_findings(filename: &str, opts: &LintOptions) -> Vec<Finding> {
    if opts.engine != ContainerEngine::Podman || !rule_id_enabled(opts, "DF075") {
        return Vec::new();
    }
    let is_preprocessed = Path::new(filename)
        .file_name()
        .is_some_and(|name| name == "Containerfile.in");
    if !is_preprocessed {
        return Vec::new();
    }
    vec![Finding {
        rule: "DF075".into(),
        severity: Severity::Info,
        line: 1,
        column: 1,
        end_line: 1,
        end_column: 1,
        message: "Containerfile.in is preprocessed by Podman with CPP; lint the generated Containerfile too".into(),
        roast: "CPP gets the last word here. Make sure the file Podman actually builds gets roasted too.".into(),
    }]
}

/// Read `path` from disk and lint it. Thin wrapper around `lint_content`.
pub fn lint_file(path: &Path, opts: &LintOptions) -> Result<LintResult> {
    let context = path.parent().unwrap_or_else(|| Path::new("."));
    lint_file_with_context(path, context, opts)
}

/// Read and lint a Dockerfile using the context selected by Compose, Bake, or
/// repository discovery when resolving its effective `.dockerignore`.
pub fn lint_file_with_context(
    path: &Path,
    context: &Path,
    opts: &LintOptions,
) -> Result<LintResult> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read '{}'", path.display()))?;
    let mut result = lint_content_without_context(&content, &path.display().to_string(), opts);
    if opts.check_dockerignore && rule_id_enabled(opts, "DF033") {
        add_ignorefile_finding(&mut result, path, context, opts);
    }
    if rule_id_enabled(opts, "DF077") {
        add_copy_ignored_findings(&mut result, path, context, opts);
    }
    if opts.check_dockerignore && rule_id_enabled(opts, "DF096") {
        add_dockerignore_coverage_finding(&mut result, path, context, opts);
    }
    if opts.check_eol {
        add_eol_findings(&mut result, &content, opts);
    }
    if opts.check_security {
        add_trivy_findings(&mut result, &content, opts);
    }
    if opts.check_stale {
        add_staleness_findings(&mut result, &content, opts);
    }
    if opts.check_fresh_digest {
        add_digest_freshness_findings(&mut result, &content, opts);
    }
    if opts.verify_signatures {
        add_signature_findings(&mut result, &content, opts);
    }
    if rule_id_enabled(opts, "DF007") {
        contextualize_copy_all_findings(&mut result, path, context, opts);
    }
    finalize_findings(&content, &mut result.findings, opts);
    if opts.plan_fixes {
        result.fix_plan = fixes::plan(
            &result.file,
            &content,
            &result.findings,
            &std::collections::HashSet::new(),
        )
        .ok();
    }
    Ok(result)
}

fn rule_enabled(opts: &LintOptions, rule: &rules::Rule) -> bool {
    let selected_by_id = opts.only_rules.is_empty()
        || opts
            .only_rules
            .iter()
            .any(|selected| selected.eq_ignore_ascii_case(rule.id));
    let selected_by_category = !opts.only_rules.is_empty()
        || opts.categories.is_empty()
        || matches!(rule.id, "DF071" | "DF072")
        || rule.categories().iter().any(|category| {
            opts.categories
                .iter()
                .any(|selected| selected.eq_ignore_ascii_case(category))
        });
    let skipped_by_category = opts.only_rules.is_empty()
        && rule.categories().iter().any(|category| {
            opts.skip_categories
                .iter()
                .any(|skipped| skipped.eq_ignore_ascii_case(category))
        });
    selected_by_id
        && selected_by_category
        && !skipped_by_category
        && !opts
            .skip_rules
            .iter()
            .any(|skipped| skipped.eq_ignore_ascii_case(rule.id))
}

pub(crate) fn rule_id_enabled(opts: &LintOptions, id: &str) -> bool {
    rules::all_rules()
        .iter()
        .find(|rule| rule.id.eq_ignore_ascii_case(id))
        .is_some_and(|rule| rule_enabled(opts, rule))
}

fn finalize_findings(content: &str, findings: &mut Vec<Finding>, opts: &LintOptions) {
    let document = parser::parse_document(content);
    for finding in findings
        .iter_mut()
        .filter(|finding| finding.line > 0 && finding.column == 0)
    {
        if let Some(instruction) = document
            .instructions
            .iter()
            .find(|instruction| instruction.line == finding.line)
        {
            finding.column = instruction.span.start.column;
            finding.end_line = instruction.span.end.line;
            finding.end_column = instruction.span.end.column;
        }
    }
    crate::policy::apply_inline_suppressions(content, findings, opts);
    for finding in findings.iter_mut() {
        if let Some(severity) = opts.severity_overrides.get(&finding.rule) {
            finding.severity = *severity;
        }
    }
    findings.retain(|finding| finding.severity >= opts.min_severity);
    findings.sort_by(|a, b| a.line.cmp(&b.line).then(b.severity.cmp(&a.severity)));
}

fn context_is_in_git_repo(context: &Path) -> bool {
    let mut dir = context;
    loop {
        if dir.join(".git").exists() {
            return true;
        }
        match dir.parent() {
            Some(parent) => dir = parent,
            None => return false,
        }
    }
}

fn add_ignorefile_finding(
    result: &mut LintResult,
    dockerfile: &Path,
    context: &Path,
    opts: &LintOptions,
) {
    if !rule_id_enabled(opts, "DF033") {
        return;
    }
    // Skip when the Dockerfile is not inside a git repository. Outside a repo
    // (CI artifact dirs, flat corpora) the path is not a real build context,
    // so the missing-.dockerignore check produces only false positives.
    if !context_is_in_git_repo(context) {
        return;
    }
    let problem = match repository::ignorefile_problem_for_engine(dockerfile, context, opts.engine)
    {
        Ok(problem) => problem,
        Err(error) => {
            result.findings.push(Finding {
                column: 0,
                end_line: 0,
                end_column: 0,
                rule: "DF033".into(),
                severity: Severity::Info,
                line: 0,
                message: format!("Cannot read the effective build-context ignore file: {error}"),
                roast: "The build-context filter is unreadable, so nobody can tell what the image build will receive.".to_string(),
            });
            return;
        }
    };
    let Some(problem) = problem else {
        return;
    };
    let message = match problem {
        DockerignoreProblem::Missing { expected } => format!(
            "No effective build-context ignore file for '{}' (expected '{}')",
            context.display(),
            expected.display()
        ),
        DockerignoreProblem::Empty { path } => format!(
            "Effective build-context ignore file '{}' has no exclusion patterns",
            path.display()
        ),
    };
    result.findings.push(Finding {
        column: 0,
        end_line: 0,
        end_column: 0,
        rule: "DF033".into(),
        severity: Severity::Info,
        line: 0,
        message,
        roast: "This build context has no effective exclusions, so caches, repositories, dependencies, and secrets can all join the image-build road trip.".to_string(),
    });
}

fn add_copy_ignored_findings(
    result: &mut LintResult,
    dockerfile: &Path,
    context: &Path,
    opts: &LintOptions,
) {
    let ignored = match repository::ignored_copy_sources(dockerfile, context, opts.engine) {
        Ok(ignored) => ignored,
        Err(_) => return,
    };
    for (line, source) in ignored {
        result.findings.push(Finding {
            rule: "DF077".into(), severity: Severity::Error, line, column: 0, end_line: 0, end_column: 0,
            message: format!("{} source '{}' is excluded by the effective build-context ignore file", "COPY/ADD", source),
            roast: "That source is ignored before the build starts. Docker cannot copy a file it never received.".into(),
        });
    }
}

fn add_dockerignore_coverage_finding(
    result: &mut LintResult,
    dockerfile: &Path,
    context: &Path,
    opts: &LintOptions,
) {
    let gaps = match repository::dockerignore_sensitive_gaps(dockerfile, context, opts.engine) {
        Ok(g) => g,
        Err(_) => return,
    };
    if gaps.is_empty() {
        return;
    }
    result.findings.push(Finding {
        rule: "DF096".into(),
        severity: Severity::Warning,
        line: 0,
        column: 0,
        end_line: 0,
        end_column: 0,
        message: format!(".dockerignore is missing protections for: {}", gaps.join(", ")),
        roast: format!(
            "Your .dockerignore does not exclude: {}. These patterns can silently ship              secrets into your image if they exist in the build context.",
            gaps.join(", ")
        ),
    });
}


// ─── DF100: EOL base image detection ───────────────────────────────────────

pub fn eol_product_for_image(image: &str) -> Option<&'static str> {
    let lower = image.to_ascii_lowercase();
    let path_part = lower.rsplit_once('/').map_or(lower.as_str(), |(_, r)| r);
    let name = path_part.split([':', '@']).next().unwrap_or(path_part);
    match name {
        "node" | "nodejs" => Some("nodejs"),
        "python" => Some("python"),
        "ruby" => Some("ruby"),
        "php" => Some("php"),
        "golang" => Some("go"),
        "debian" => Some("debian"),
        "ubuntu" => Some("ubuntu"),
        "alpine" => Some("alpine"),
        "nginx" => Some("nginx"),
        "postgres" | "postgresql" => Some("postgresql"),
        "mysql" => Some("mysql"),
        "redis" => Some("redis"),
        "openjdk" => Some("openjdk"),
        "perl" => Some("perl"),
        _ => None,
    }
}

pub fn eol_tag_for_image(image: &str) -> Option<String> {
    let path_part = image.rsplit_once('/').map_or(image, |(_, r)| r);
    // Digest-only references (image@sha256:...) have no tag; tag@digest keeps its tag
    let name_and_tag = path_part.split_once('@').map_or(path_part, |(name, _)| name);
    let (_, tag) = name_and_tag.split_once(':')?;
    if tag.eq_ignore_ascii_case("latest") || tag.eq_ignore_ascii_case("edge") {
        return None;
    }
    // Strip variant suffix: "18.20.4-alpine3.19" -> "18.20.4", "3.12-slim" -> "3.12"
    Some(tag.split('-').next().unwrap_or(tag).to_string())
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn fetch_eol_product(product: &str) -> Option<Vec<serde_json::Value>> {
    let url = format!("https://endoflife.date/api/{product}.json");
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(10))
        .build();
    let resp = agent.get(&url).call().ok()?;
    if resp.status() == 404 {
        return None;
    }
    resp.into_json::<Vec<serde_json::Value>>().ok()
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn fetch_eol_product(_product: &str) -> Option<Vec<serde_json::Value>> {
    None
}

fn find_eol_entry<'a>(
    cycles: &'a [serde_json::Value],
    product: &str,
    tag: &str,
) -> Option<&'a serde_json::Value> {
    let mut sorted: Vec<&serde_json::Value> = cycles.iter().collect();
    sorted.sort_by_key(|e| std::cmp::Reverse(e["cycle"].as_str().map_or(0, str::len)));
    sorted.into_iter().find(|e| {
        let cycle = e["cycle"].as_str().unwrap_or("");
        tag == cycle
            || tag.starts_with(&format!("{cycle}."))
            || tag.starts_with(&format!("{cycle}-"))
            || (matches!(product, "debian" | "ubuntu") && is_codename_of(e, tag))
    })
}

/// Debian and Ubuntu tags usually use the codename, such as `debian:bullseye` or
/// `ubuntu:focal`. endoflife.date lists it as "Bullseye" or "Focal Fossa".
fn is_codename_of(entry: &serde_json::Value, tag: &str) -> bool {
    entry["codename"]
        .as_str()
        .and_then(|codename| codename.split_whitespace().next())
        .is_some_and(|codename| codename.eq_ignore_ascii_case(tag))
}

fn is_eol_entry(entry: &serde_json::Value) -> bool {
    match &entry["eol"] {
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::String(date_str) => {
            let today = time::OffsetDateTime::now_utc().date();
            let today_str = format!(
                "{:04}-{:02}-{:02}",
                today.year(),
                today.month() as u8,
                today.day()
            );
            date_str.as_str() <= today_str.as_str()
        }
        _ => false,
    }
}

fn add_eol_findings(result: &mut LintResult, content: &str, opts: &LintOptions) {
    if !opts.check_eol || !rule_id_enabled(opts, "DF100") {
        return;
    }
    let instructions = parser::parse(content);
    let global_args = {
        let mut map = std::collections::HashMap::new();
        for instr in instructions
            .iter()
            .take_while(|i| i.instruction != "FROM")
            .filter(|i| i.instruction == "ARG")
        {
            if let Some(word) = instr.words.first() {
                if let Some((name, value)) = word.value.split_once('=') {
                    map.insert(name.to_string(), value.to_string());
                }
            }
        }
        map
    };
    let mut stage_aliases: std::collections::HashSet<String> = Default::default();
    let mut eol_cache: std::collections::HashMap<String, Option<Vec<serde_json::Value>>> =
        Default::default();

    for instr in instructions.iter().filter(|i| i.instruction == "FROM") {
        let mut tokens = instr.arguments.split_whitespace();
        let Some(raw_image) = tokens.find(|t| !t.starts_with("--")) else { continue };
        let alias = match (tokens.next(), tokens.next()) {
            (Some(kw), Some(a)) if kw.eq_ignore_ascii_case("as") => Some(a),
            _ => None,
        };

        // Resolve ARG variables
        let resolved_opt = {
            let mut val = raw_image.to_string();
            for _ in 0..8 {
                let prev = val.clone();
                for (k, v) in &global_args {
                    val = val.replace(&format!("${{{k}}}"), v).replace(&format!("${k}"), v);
                }
                if val == prev { break; }
            }
            if val.contains('$') { None } else { Some(val) }
        };
        let image = match &resolved_opt {
            Some(s) => s.as_str(),
            None => {
                if let Some(a) = alias { stage_aliases.insert(a.to_ascii_lowercase()); }
                continue;
            }
        };

        if image.eq_ignore_ascii_case("scratch")
            || stage_aliases.contains(&image.to_ascii_lowercase())
        {
            if let Some(a) = alias { stage_aliases.insert(a.to_ascii_lowercase()); }
            continue;
        }

        let Some(product) = eol_product_for_image(image) else {
            if let Some(a) = alias { stage_aliases.insert(a.to_ascii_lowercase()); }
            continue;
        };
        let Some(tag) = eol_tag_for_image(image) else {
            if let Some(a) = alias { stage_aliases.insert(a.to_ascii_lowercase()); }
            continue;
        };

        let cycles = eol_cache
            .entry(product.to_string())
            .or_insert_with(|| fetch_eol_product(product));

        if let Some(cycles) = cycles.as_deref() {
            if let Some(entry) = find_eol_entry(cycles, product, &tag) {
                if is_eol_entry(entry) {
                    let eol_date = entry["eol"]
                        .as_str()
                        .map(|d| format!(" (EOL: {d})"))
                        .unwrap_or_default();
                    let (message, roast) = if image.contains('@') {
                        (
                            format!(
                                "Base image '{image}' has a tag for an end-of-life {product} release{eol_date}"
                            ),
                            "Check which release the digest pins and update to a supported release."
                                .to_string(),
                        )
                    } else {
                        (
                            format!(
                                "Base image '{image}' uses an end-of-life {product} release{eol_date}"
                            ),
                            format!(
                                "This {product} release is no longer receiving security patches.                              You're shipping known vulnerabilities on purpose. Update to a                              supported release."
                            ),
                        )
                    };
                    result.findings.push(Finding {
                        rule: "DF100".into(),
                        severity: Severity::Warning,
                        line: instr.line,
                        column: 0,
                        end_line: 0,
                        end_column: 0,
                        message,
                        roast,
                    });
                }
            }
        }

        if let Some(a) = alias {
            stage_aliases.insert(a.to_ascii_lowercase());
        }
    }
}


// ─── DF101: Security vulnerability scan (Trivy / Grype) ─────────────────────

#[derive(Default)]
struct VulnCounts {
    critical: usize,
    fixable_critical: usize,
    high: usize,
    fixable_high: usize,
    medium: usize,
    fixable_medium: usize,
    low: usize,
    fixable_low: usize,
    kev_ids: Vec<String>,
}

impl VulnCounts {
    fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low
    }

    fn severity(&self) -> Severity {
        if self.critical > 0 { Severity::Error }
        else if self.high > 0 { Severity::Warning }
        else { Severity::Info }
    }

    fn summary_parts(&self) -> Vec<String> {
        let mut parts = Vec::new();
        for (count, fixable, label) in [
            (self.critical, self.fixable_critical, "critical"),
            (self.high, self.fixable_high, "high"),
            (self.medium, self.fixable_medium, "medium"),
            (self.low, self.fixable_low, "low"),
        ] {
            if count == 0 { continue; }
            if fixable > 0 {
                parts.push(format!("{count} {label} ({fixable} fixable)"));
            } else {
                parts.push(format!("{count} {label}"));
            }
        }
        parts
    }
}

static KEV_CACHE: OnceLock<std::collections::HashSet<String>> = OnceLock::new();

fn kev_ids() -> &'static std::collections::HashSet<String> {
    KEV_CACHE.get_or_init(|| fetch_kev_ids().unwrap_or_default())
}

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn fetch_kev_ids() -> Option<std::collections::HashSet<String>> {
    let url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(8))
        .build();
    let resp = agent.get(url).call().ok()?;
    let json: serde_json::Value = resp.into_json().ok()?;
    Some(
        json["vulnerabilities"]
            .as_array()?
            .iter()
            .filter_map(|v| v["cveID"].as_str().map(|s| s.to_string()))
            .collect(),
    )
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn fetch_kev_ids() -> Option<std::collections::HashSet<String>> {
    None
}

fn run_trivy(image: &str) -> Option<VulnCounts> {
    let output = std::process::Command::new("trivy")
        .args(["image", "--format", "json", "--quiet", "--no-progress", image])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
    let kev = kev_ids();
    let mut counts = VulnCounts::default();
    for result in json["Results"].as_array().unwrap_or(&vec![]) {
        for vuln in result["Vulnerabilities"].as_array().unwrap_or(&vec![]) {
            let fixable = vuln["FixedVersion"].as_str().map_or(false, |v| !v.is_empty());
            let cve_id = vuln["VulnerabilityID"].as_str().unwrap_or("");
            if kev.contains(cve_id) {
                counts.kev_ids.push(cve_id.to_string());
            }
            match vuln["Severity"].as_str().unwrap_or("") {
                "CRITICAL" => { counts.critical += 1; if fixable { counts.fixable_critical += 1; } }
                "HIGH"     => { counts.high += 1; if fixable { counts.fixable_high += 1; } }
                "MEDIUM"   => { counts.medium += 1; if fixable { counts.fixable_medium += 1; } }
                "LOW"      => { counts.low += 1; if fixable { counts.fixable_low += 1; } }
                _ => {}
            }
        }
    }
    if counts.total() == 0 { None } else { Some(counts) }
}

fn run_grype(image: &str) -> Option<VulnCounts> {
    let output = std::process::Command::new("grype")
        .args([image, "-o", "json", "--quiet"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
    let kev = kev_ids();
    let mut counts = VulnCounts::default();
    for m in json["matches"].as_array().unwrap_or(&vec![]) {
        let vuln = &m["vulnerability"];
        let fixable = vuln["fix"]["state"].as_str() == Some("fixed");
        let cve_id = vuln["id"].as_str().unwrap_or("");
        if kev.contains(cve_id) {
            counts.kev_ids.push(cve_id.to_string());
        }
        match vuln["severity"].as_str().unwrap_or("") {
            "Critical" => { counts.critical += 1; if fixable { counts.fixable_critical += 1; } }
            "High"     => { counts.high += 1; if fixable { counts.fixable_high += 1; } }
            "Medium"   => { counts.medium += 1; if fixable { counts.fixable_medium += 1; } }
            "Low"      => { counts.low += 1; if fixable { counts.fixable_low += 1; } }
            _ => {}
        }
    }
    if counts.total() == 0 { None } else { Some(counts) }
}

fn run_security_scan(image: &str, backend: SecurityBackend) -> (Option<VulnCounts>, &'static str) {
    match backend {
        SecurityBackend::Trivy => (run_trivy(image), "Trivy"),
        SecurityBackend::Grype => (run_grype(image), "Grype"),
        SecurityBackend::Auto => {
            let counts = run_trivy(image);
            if counts.is_some() {
                (counts, "Trivy")
            } else {
                (run_grype(image), "Grype")
            }
        }
    }
}

fn add_trivy_findings(result: &mut LintResult, content: &str, opts: &LintOptions) {
    if !opts.check_security || !rule_id_enabled(opts, "DF101") {
        return;
    }
    let instructions = parser::parse(content);
    let from_instrs: Vec<_> = instructions.iter().filter(|i| i.instruction == "FROM").collect();
    let total_stages = from_instrs.len();
    let mut stage_aliases: std::collections::HashSet<String> = Default::default();
    let mut scanned: std::collections::HashSet<String> = Default::default();

    for (idx, instr) in from_instrs.iter().enumerate() {
        let mut tokens = instr.arguments.split_whitespace();
        let Some(image) = tokens.find(|t| !t.starts_with("--")) else { continue };
        let alias = match (tokens.next(), tokens.next()) {
            (Some(kw), Some(a)) if kw.eq_ignore_ascii_case("as") => Some(a),
            _ => None,
        };

        if image.eq_ignore_ascii_case("scratch")
            || stage_aliases.contains(&image.to_ascii_lowercase())
        {
            if let Some(a) = alias { stage_aliases.insert(a.to_ascii_lowercase()); }
            continue;
        }

        let stage_label = if total_stages <= 1 {
            String::new()
        } else if idx + 1 == total_stages {
            " (runtime stage)".to_string()
        } else {
            " (build stage)".to_string()
        };

        if scanned.insert(image.to_ascii_lowercase()) {
            let (counts_opt, backend_name) = run_security_scan(image, opts.security_backend);
            if let Some(counts) = counts_opt {
                let parts = counts.summary_parts();
                let kev_note = if counts.kev_ids.is_empty() {
                    String::new()
                } else {
                    format!("; {} in CISA KEV", counts.kev_ids.len())
                };
                result.findings.push(Finding {
                    rule: "DF101".into(),
                    severity: counts.severity(),
                    line: instr.line,
                    column: 0,
                    end_line: 0,
                    end_column: 0,
                    message: format!(
                        "{backend_name} found {} CVE(s) in '{image}'{stage_label}: {}{kev_note}",
                        counts.total(),
                        parts.join(", ")
                    ),
                    roast: format!(
                        "'{image}' has known CVEs. Run '{} image {image}' for the full \
                         list with fix versions. Upgrade to a newer patch release or switch \
                         to a more hardened image variant.",
                        backend_name.to_ascii_lowercase()
                    ),
                });
            }
        }

        if let Some(a) = alias {
            stage_aliases.insert(a.to_ascii_lowercase());
        }
    }
}

// ─── Date helpers ────────────────────────────────────────────────────────────

fn parse_ymd(date: &str) -> Option<(i32, u8, u8)> {
    let mut parts = date.splitn(3, '-');
    let y: i32 = parts.next()?.parse().ok()?;
    let m: u8 = parts.next()?.parse().ok()?;
    let d: u8 = parts.next()?.parse().ok()?;
    Some((y, m, d))
}

// Returns the Julian Day Number for a Gregorian calendar date.
fn ymd_to_days(y: i32, m: u8, d: u8) -> u64 {
    // Algorithm from https://en.wikipedia.org/wiki/Julian_day
    let y = y as i64;
    let m = m as i64;
    let d = d as i64;
    let jdn = (1461 * (y + 4800 + (m - 14) / 12)) / 4
        + (367 * (m - 2 - 12 * ((m - 14) / 12))) / 12
        - (3 * ((y + 4900 + (m - 14) / 12) / 100)) / 4
        + d
        - 32075;
    jdn as u64
}

// ─── DF102: Image staleness (Docker Hub last-push) ──────────────────────────

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn dockerhub_last_push_days_ago(image: &str) -> Option<u64> {
    // Only works for Docker Hub (no registry prefix, or docker.io prefix)
    let lower = image.to_ascii_lowercase();
    let name_tag = if let Some((host, rest)) = lower.split_once('/') {
        if host.contains('.') || host.contains(':') {
            return None; // non-Docker Hub registry
        }
        // Could be "library/name:tag" or "org/name:tag" — reconstruct
        rest
    } else {
        lower.as_str()
    };
    // Strip digest
    let name_tag = name_tag.split('@').next().unwrap_or(name_tag);
    let (repo, tag) = name_tag.split_once(':').unwrap_or((name_tag, "latest"));
    // Docker Hub uses "library/name" for official images
    let repo_path = if repo.contains('/') {
        repo.to_string()
    } else {
        format!("library/{repo}")
    };

    let url = format!("https://hub.docker.com/v2/repositories/{repo_path}/tags/{tag}");
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(10))
        .build();
    let resp = agent.get(&url).call().ok()?;
    if resp.status() != 200 {
        return None;
    }
    let json: serde_json::Value = resp.into_json().ok()?;
    let last_updated = json["last_updated"].as_str()?;
    // Parse ISO-8601 date (e.g. "2023-06-15T12:00:00.000000Z")
    let date_part = last_updated.split('T').next()?;
    let push_date = parse_ymd(date_part)?;
    let today = time::OffsetDateTime::now_utc().date();
    let today_secs = ymd_to_days(today.year(), today.month() as u8, today.day());
    let push_secs = ymd_to_days(push_date.0, push_date.1, push_date.2);
    if today_secs < push_secs { None } else { Some(today_secs - push_secs) }
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn dockerhub_last_push_days_ago(_image: &str) -> Option<u64> {
    None
}

fn add_staleness_findings(result: &mut LintResult, content: &str, opts: &LintOptions) {
    if !opts.check_stale || !rule_id_enabled(opts, "DF102") {
        return;
    }
    let instructions = parser::parse(content);
    let mut stage_aliases: std::collections::HashSet<String> = Default::default();
    let mut checked: std::collections::HashSet<String> = Default::default();
    const STALE_DAYS: u64 = 180;

    for instr in instructions.iter().filter(|i| i.instruction == "FROM") {
        let mut tokens = instr.arguments.split_whitespace();
        let Some(image) = tokens.find(|t| !t.starts_with("--")) else { continue };
        let alias = match (tokens.next(), tokens.next()) {
            (Some(kw), Some(a)) if kw.eq_ignore_ascii_case("as") => Some(a),
            _ => None,
        };

        if image.eq_ignore_ascii_case("scratch")
            || stage_aliases.contains(&image.to_ascii_lowercase())
        {
            if let Some(a) = alias { stage_aliases.insert(a.to_ascii_lowercase()); }
            continue;
        }

        if checked.insert(image.to_ascii_lowercase()) {
            if let Some(days) = dockerhub_last_push_days_ago(image) {
                if days > STALE_DAYS {
                    result.findings.push(Finding {
                        rule: "DF102".into(),
                        severity: Severity::Warning,
                        line: instr.line,
                        column: 0,
                        end_line: 0,
                        end_column: 0,
                        message: format!(
                            "'{image}' was last pushed to Docker Hub {days} days ago (threshold: {STALE_DAYS})"
                        ),
                        roast: format!(
                            "'{image}' hasn't been updated in {days} days. Stale images miss security \
                             patches. Check if a newer tag exists or switch to an actively maintained image."
                        ),
                    });
                }
            }
        }

        if let Some(a) = alias {
            stage_aliases.insert(a.to_ascii_lowercase());
        }
    }
}


// ─── DF103: Digest freshness ─────────────────────────────────────────────────

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn fetch_current_digest(image: &str) -> Option<String> {
    // image must contain @ for a digest pin; we fetch the current digest for image:tag
    // e.g. "alpine:3.20@sha256:abc" → fetch digest for "alpine:3.20" and compare
    let (image_ref, _pinned_digest) = image.split_once('@')?;
    // Only Docker Hub images for now
    let lower = image_ref.to_ascii_lowercase();
    let name_tag = if let Some((host, _rest)) = lower.split_once('/') {
        if host.contains('.') || host.contains(':') {
            return None;
        }
        lower.as_str()
    } else {
        lower.as_str()
    };
    let (name, tag) = name_tag.split_once(':').unwrap_or((name_tag, "latest"));
    let repo = if name.contains('/') {
        name.to_string()
    } else {
        format!("library/{name}")
    };

    // Get bearer token from Docker Hub auth
    let auth_url = format!(
        "https://auth.docker.io/token?service=registry.docker.io&scope=repository:{}:pull",
        repo
    );
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(10))
        .build();
    let token_resp: serde_json::Value = agent.get(&auth_url).call().ok()?.into_json().ok()?;
    let token = token_resp["token"].as_str()?;

    let manifest_url = format!("https://registry-1.docker.io/v2/{repo}/manifests/{tag}");
    let resp = agent
        .get(&manifest_url)
        .set("Authorization", &format!("Bearer {token}"))
        .set("Accept", "application/vnd.docker.distribution.manifest.v2+json,application/vnd.oci.image.manifest.v1+json")
        .call()
        .ok()?;
    // The digest is in the Docker-Content-Digest response header
    resp.header("Docker-Content-Digest").map(|d| d.to_string())
}

#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn fetch_current_digest(_image: &str) -> Option<String> {
    None
}

fn add_digest_freshness_findings(result: &mut LintResult, content: &str, opts: &LintOptions) {
    if !opts.check_fresh_digest || !rule_id_enabled(opts, "DF103") {
        return;
    }
    let instructions = parser::parse(content);
    let mut stage_aliases: std::collections::HashSet<String> = Default::default();
    let mut checked: std::collections::HashSet<String> = Default::default();

    for instr in instructions.iter().filter(|i| i.instruction == "FROM") {
        let mut tokens = instr.arguments.split_whitespace();
        let Some(image) = tokens.find(|t| !t.starts_with("--")) else { continue };
        let alias = match (tokens.next(), tokens.next()) {
            (Some(kw), Some(a)) if kw.eq_ignore_ascii_case("as") => Some(a),
            _ => None,
        };

        if image.eq_ignore_ascii_case("scratch")
            || stage_aliases.contains(&image.to_ascii_lowercase())
        {
            if let Some(a) = alias { stage_aliases.insert(a.to_ascii_lowercase()); }
            continue;
        }

        // Only process digest-pinned references
        if !image.contains('@') {
            if let Some(a) = alias { stage_aliases.insert(a.to_ascii_lowercase()); }
            continue;
        }

        if checked.insert(image.to_ascii_lowercase()) {
            let pinned_digest = image.split('@').nth(1).unwrap_or("");
            if let Some(current) = fetch_current_digest(image) {
                if !current.is_empty() && current != pinned_digest {
                    result.findings.push(Finding {
                        rule: "DF103".into(),
                        severity: Severity::Warning,
                        line: instr.line,
                        column: 0,
                        end_line: 0,
                        end_column: 0,
                        message: format!(
                            "'{image}' pinned digest is outdated — current registry digest is '{current}'"
                        ),
                        roast: format!(
                            "The registry now serves a different image for this tag. \
                             Your pin is stale: update to '{current}' to get the latest security patches."
                        ),
                    });
                }
            }
        }

        if let Some(a) = alias {
            stage_aliases.insert(a.to_ascii_lowercase());
        }
    }
}


// ─── DF104: Image signature verification via cosign ─────────────────────────

#[derive(Debug, PartialEq, Eq)]
enum CosignResult {
    Verified,
    NoSignature,
    NotInstalled,
}

fn run_cosign(image: &str) -> CosignResult {
    let output = std::process::Command::new("cosign")
        .args([
            "verify",
            "--insecure-ignore-tlog",
            "--certificate-identity-regexp=.*",
            "--certificate-oidc-issuer-regexp=.*",
            image,
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output();
    match output {
        Err(_) => CosignResult::NotInstalled,
        Ok(out) if out.status.success() => CosignResult::Verified,
        Ok(_) => CosignResult::NoSignature,
    }
}

fn add_signature_findings(result: &mut LintResult, content: &str, opts: &LintOptions) {
    if !opts.verify_signatures || !rule_id_enabled(opts, "DF104") {
        return;
    }
    let instructions = parser::parse(content);
    let mut stage_aliases: std::collections::HashSet<String> = Default::default();
    let mut checked: std::collections::HashSet<String> = Default::default();

    for instr in instructions.iter().filter(|i| i.instruction == "FROM") {
        let mut tokens = instr.arguments.split_whitespace();
        let Some(image) = tokens.find(|t| !t.starts_with("--")) else { continue };
        let alias = match (tokens.next(), tokens.next()) {
            (Some(kw), Some(a)) if kw.eq_ignore_ascii_case("as") => Some(a),
            _ => None,
        };

        if image.eq_ignore_ascii_case("scratch")
            || stage_aliases.contains(&image.to_ascii_lowercase())
        {
            if let Some(a) = alias { stage_aliases.insert(a.to_ascii_lowercase()); }
            continue;
        }

        if checked.insert(image.to_ascii_lowercase()) {
            match run_cosign(image) {
                CosignResult::NoSignature => {
                    result.findings.push(Finding {
                        rule: "DF104".into(),
                        severity: Severity::Warning,
                        line: instr.line,
                        column: 0,
                        end_line: 0,
                        end_column: 0,
                        message: format!(
                            "'{image}' has no verifiable cosign signature"
                        ),
                        roast: format!(
                            "'{image}' was not signed with cosign. Without signature verification \
                             you cannot confirm the image came from its claimed publisher. \
                             Sign your images or use a base that publishes cosign signatures."
                        ),
                    });
                }
                CosignResult::Verified | CosignResult::NotInstalled => {}
            }
        }

        if let Some(a) = alias {
            stage_aliases.insert(a.to_ascii_lowercase());
        }
    }
}


fn contextualize_copy_all_findings(
    result: &mut LintResult,
    dockerfile: &Path,
    context: &Path,
    opts: &LintOptions,
) {
    let Ok(Some(unignored)) =
        repository::unignored_common_copy_all_hazards(dockerfile, context, opts.engine)
    else {
        // No effective ignore file: the default "consider a .dockerignore
        // file" wording is accurate, so leave the finding untouched.
        return;
    };
    for finding in result
        .findings
        .iter_mut()
        .filter(|finding| finding.rule == "DF007")
    {
        if unignored.is_empty() {
            finding.message =
                "COPY . uses a protected build context but still broadens cache invalidation"
                    .into();
            finding.roast = "Your ignore file keeps .git, node_modules, .env, and dist out of the build context. Nice. COPY . still makes every included file part of this layer's cache key, so prefer explicit copies when practical.".into();
        } else {
            finding.message = format!(
                "COPY . copies the entire build context — the effective ignore file still lets {} through",
                unignored.join(", ")
            );
            finding.roast = format!(
                "You have a .dockerignore, but it never mentions {}. COPY . scoops all of that into the image and the layer cache anyway. Widen the ignore file or copy explicit paths.",
                unignored.join(", ")
            );
        }
    }
}

pub fn has_errors(findings: &[Finding]) -> bool {
    findings.iter().any(|f| f.severity == Severity::Error)
}

#[cfg(test)]
mod tests {
    use super::find_eol_entry;

    #[test]
    fn eol_entry_is_found_by_version_or_codename() {
        let debian = [
            serde_json::json!({"cycle": "12", "codename": "Bookworm"}),
            serde_json::json!({"cycle": "10", "codename": "Buster"}),
        ];
        let ubuntu = [
            serde_json::json!({"cycle": "22.04", "codename": "Jammy Jellyfish"}),
            serde_json::json!({"cycle": "20.04", "codename": "Focal Fossa"}),
        ];
        let node = [serde_json::json!({"cycle": "4", "codename": "Argon"})];
        let cycle = |cycles: &[serde_json::Value], product, tag| {
            find_eol_entry(cycles, product, tag)
                .map(|entry| entry["cycle"].as_str().unwrap().to_string())
        };

        assert_eq!(cycle(&debian, "debian", "buster").as_deref(), Some("10"));
        assert_eq!(cycle(&debian, "debian", "10.13").as_deref(), Some("10"));
        assert_eq!(cycle(&ubuntu, "ubuntu", "FoCaL").as_deref(), Some("20.04"));
        assert_eq!(cycle(&ubuntu, "ubuntu", "20.04").as_deref(), Some("20.04"));
        assert_eq!(cycle(&debian, "debian", "stable"), None);
        assert_eq!(cycle(&ubuntu, "ubuntu", "fossa"), None);
        assert_eq!(cycle(&node, "nodejs", "argon"), None);
    }
}
