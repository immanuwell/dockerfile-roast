//! `droast recommend` — static base-image alternative suggestions.

use crate::parser;

pub struct RecommendOptions {
    /// Include alternatives even when the current image is already a good choice.
    pub show_all: bool,
}

impl Default for RecommendOptions {
    fn default() -> Self {
        Self { show_all: false }
    }
}

pub struct RecommendReport {
    pub entries: Vec<RecommendEntry>,
}

pub struct RecommendEntry {
    /// The image referenced in the FROM instruction (after ARG expansion where possible).
    pub image: String,
    /// Line number of the FROM instruction.
    pub line: usize,
    /// Whether this is the final/runtime stage.
    pub is_runtime: bool,
    pub alternatives: Vec<Alternative>,
}

pub struct Alternative {
    pub image: String,
    pub reason: String,
}

/// Build a recommendation report for the given Dockerfile content.
pub fn recommend(content: &str, _opts: &RecommendOptions) -> RecommendReport {
    let instructions = parser::parse(content);
    let from_instrs: Vec<_> = instructions
        .iter()
        .filter(|i| i.instruction == "FROM")
        .collect();
    let total_stages = from_instrs.len();

    let mut stage_aliases: std::collections::HashSet<String> = Default::default();
    let mut entries = Vec::new();

    for (idx, instr) in from_instrs.iter().enumerate() {
        let mut tokens = instr.arguments.split_whitespace();
        let Some(image) = tokens.find(|t| !t.starts_with("--")) else {
            continue;
        };
        let alias = match (tokens.next(), tokens.next()) {
            (Some(kw), Some(a)) if kw.eq_ignore_ascii_case("as") => Some(a),
            _ => None,
        };

        if image.eq_ignore_ascii_case("scratch")
            || stage_aliases.contains(&image.to_ascii_lowercase())
        {
            if let Some(a) = alias {
                stage_aliases.insert(a.to_ascii_lowercase());
            }
            continue;
        }

        let is_runtime = idx + 1 == total_stages;
        let alternatives = build_alternatives(image, is_runtime, total_stages > 1);

        if !alternatives.is_empty() {
            entries.push(RecommendEntry {
                image: image.to_string(),
                line: instr.line,
                is_runtime,
                alternatives,
            });
        }

        if let Some(a) = alias {
            stage_aliases.insert(a.to_ascii_lowercase());
        }
    }

    RecommendReport { entries }
}

fn build_alternatives(image: &str, is_runtime: bool, is_multistage: bool) -> Vec<Alternative> {
    let mut alts = Vec::new();
    let lower = image.to_ascii_lowercase();
    let name_tag = lower.rsplit_once('/').map_or(lower.as_str(), |(_, r)| r);
    let name_tag = name_tag.split('@').next().unwrap_or(name_tag);
    let (name, tag) = name_tag.split_once(':').unwrap_or((name_tag, ""));
    let major = tag.split(['.', '-']).next().unwrap_or(tag);

    // Runtime stage suggestions: minimal/distroless options
    if is_runtime && is_multistage {
        match name {
            "debian" | "ubuntu" if !lower.contains("slim") && !lower.contains("minimal") => {
                alts.push(Alternative {
                    image: format!("{name}:{tag}-slim"),
                    reason: "slim variant removes docs, manpages and other rarely used files; ~40% smaller".to_string(),
                });
                alts.push(Alternative {
                    image: "gcr.io/distroless/static-debian12".to_string(),
                    reason: "no shell, no package manager — minimal attack surface for static binaries".to_string(),
                });
            }
            "debian" | "ubuntu" => {
                alts.push(Alternative {
                    image: "gcr.io/distroless/static-debian12".to_string(),
                    reason: "no shell, no package manager — minimal attack surface for static binaries".to_string(),
                });
            }
            "alpine" if !tag.is_empty() && tag != "latest" => {
                // Alpine is already minimal; suggest scratch or distroless for truly static binaries
                alts.push(Alternative {
                    image: "gcr.io/distroless/static-debian12".to_string(),
                    reason: "no shell, no musl — even smaller attack surface if your binary is fully static".to_string(),
                });
            }
            "node" if !tag.contains("alpine") && !tag.contains("slim") => {
                alts.push(Alternative {
                    image: format!("node:{major}-alpine"),
                    reason: "Alpine variant is ~3x smaller and has fewer CVEs than the full Debian image".to_string(),
                });
                alts.push(Alternative {
                    image: format!("node:{major}-slim"),
                    reason: "Debian-slim keeps glibc compatibility with ~50% size reduction".to_string(),
                });
            }
            "python" if !tag.contains("alpine") && !tag.contains("slim") => {
                alts.push(Alternative {
                    image: format!("python:{major}-slim"),
                    reason: "slim variant removes build tools and docs; smaller and faster to pull".to_string(),
                });
                alts.push(Alternative {
                    image: format!("python:{major}-alpine"),
                    reason: "Alpine variant is smallest option but requires musl-compiled extensions".to_string(),
                });
            }
            "ruby" if !tag.contains("alpine") && !tag.contains("slim") => {
                alts.push(Alternative {
                    image: format!("ruby:{major}-alpine"),
                    reason: "Alpine variant removes build tools and docs; significantly smaller".to_string(),
                });
                alts.push(Alternative {
                    image: format!("ruby:{major}-slim"),
                    reason: "slim keeps glibc for native gem compatibility with reduced footprint".to_string(),
                });
            }
            "golang" | "rust" => {
                // Build-stage images; for multi-stage the runtime stage is what matters
                alts.push(Alternative {
                    image: "scratch".to_string(),
                    reason: "empty base for fully static binaries — zero attack surface".to_string(),
                });
                alts.push(Alternative {
                    image: if name == "rust" {
                        "gcr.io/distroless/cc-debian12".to_string()
                    } else {
                        "gcr.io/distroless/static-debian12".to_string()
                    },
                    reason: "distroless runtime: no shell, no package manager, minimal OS libs only".to_string(),
                });
            }
            _ => {}
        }
    } else if !is_multistage {
        // Single-stage: suggest slimmer variants
        match name {
            "node" if !tag.contains("alpine") && !tag.contains("slim") => {
                alts.push(Alternative {
                    image: format!("node:{major}-alpine"),
                    reason: "Alpine variant is ~3x smaller and has fewer CVEs".to_string(),
                });
            }
            "python" if !tag.contains("slim") && !tag.contains("alpine") => {
                alts.push(Alternative {
                    image: format!("python:{major}-slim"),
                    reason: "slim removes build tools and docs — good for most Python apps".to_string(),
                });
            }
            "golang" | "rust" => {
                alts.push(Alternative {
                    image: format!("{name}:{tag}-alpine"),
                    reason: "Alpine build image reduces CI download time and disk usage".to_string(),
                });
            }
            _ => {}
        }
    }

    alts
}
