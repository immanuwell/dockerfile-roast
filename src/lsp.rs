//! Local Dockerfile diagnostics for editors that speak LSP.

use std::path::Path;

use anyhow::{anyhow, bail, Result};
use dockerfile_roast::{
    config::DroastConfig, linter, repository::ContainerEngine, rules, shellcheck,
};
use lsp_server::{Connection, ErrorCode, Message, Notification, Response};
use lsp_types::{
    Diagnostic, DiagnosticSeverity, DidChangeTextDocumentParams, DidCloseTextDocumentParams,
    DidOpenTextDocumentParams, NumberOrString, Position, PublishDiagnosticsParams, Range,
    ServerCapabilities, TextDocumentSyncCapability, TextDocumentSyncKind, TextDocumentSyncOptions,
    Uri,
};

use crate::{effective_settings, lint_options, Cli};

pub(super) fn run(cli: &Cli) -> Result<()> {
    let (connection, threads) = Connection::stdio();
    let capabilities = ServerCapabilities {
        text_document_sync: Some(TextDocumentSyncCapability::Options(
            TextDocumentSyncOptions {
                open_close: Some(true),
                change: Some(TextDocumentSyncKind::FULL),
                ..TextDocumentSyncOptions::default()
            },
        )),
        ..ServerCapabilities::default()
    };
    connection.initialize(serde_json::to_value(capabilities)?)?;
    serve(&connection, cli)?;
    drop(connection);
    threads.join()?;
    Ok(())
}

fn serve(connection: &Connection, cli: &Cli) -> Result<()> {
    for message in &connection.receiver {
        match message {
            Message::Request(request) => {
                if connection.handle_shutdown(&request)? {
                    return Ok(());
                }
                connection.sender.send(
                    Response::new_err(request.id, ErrorCode::MethodNotFound as i32, request.method)
                        .into(),
                )?;
            }
            Message::Notification(notification) if notification.method == "exit" => {
                bail!("LSP client exited before shutdown");
            }
            Message::Notification(notification) => {
                if let Err(error) = handle_notification(connection, notification, cli) {
                    eprintln!("droast lsp: {error:#}");
                }
            }
            Message::Response(_) => {}
        }
    }
    Ok(())
}

fn handle_notification(
    connection: &Connection,
    notification: Notification,
    cli: &Cli,
) -> Result<()> {
    let (uri, version, diagnostics) = match notification.method.as_str() {
        "textDocument/didOpen" => {
            let params: DidOpenTextDocumentParams = serde_json::from_value(notification.params)?;
            let doc = params.text_document;
            let diagnostics = document_diagnostics(cli, &doc.uri, &doc.text);
            (doc.uri, Some(doc.version), diagnostics)
        }
        "textDocument/didChange" => {
            let mut params: DidChangeTextDocumentParams =
                serde_json::from_value(notification.params)?;
            let doc = params.text_document;
            let Some(change) = params
                .content_changes
                .pop()
                .filter(|change| change.range.is_none())
            else {
                return Ok(());
            };
            let diagnostics = document_diagnostics(cli, &doc.uri, &change.text);
            (doc.uri, Some(doc.version), diagnostics)
        }
        "textDocument/didClose" => {
            let params: DidCloseTextDocumentParams = serde_json::from_value(notification.params)?;
            (params.text_document.uri, None, Vec::new())
        }
        _ => return Ok(()),
    };
    let message = Notification::new(
        "textDocument/publishDiagnostics".into(),
        PublishDiagnosticsParams::new(uri, diagnostics, version),
    );
    connection
        .sender
        .send(message.into())
        .map_err(|_| anyhow!("LSP connection closed"))
}

fn document_diagnostics(cli: &Cli, uri: &Uri, content: &str) -> Vec<Diagnostic> {
    match lint_document(cli, uri, content) {
        Ok(diagnostics) => diagnostics,
        Err(error) => {
            eprintln!("droast lsp: {}: {error:#}", uri.as_str());
            Vec::new()
        }
    }
}

fn lint_document(cli: &Cli, uri: &Uri, content: &str) -> Result<Vec<Diagnostic>> {
    let file_path = url::Url::parse(uri.as_str())
        .ok()
        .and_then(|url| url.to_file_path().ok());
    let cfg = match (&cli.config, file_path.as_deref().and_then(Path::parent)) {
        (Some(config), _) => DroastConfig::load_from(config)?,
        (None, Some(directory)) => DroastConfig::try_load_from(directory)?,
        (None, None) => DroastConfig::default(),
    };
    let path = file_path
        .as_deref()
        .unwrap_or_else(|| Path::new("Dockerfile"));
    let settings = effective_settings(&cfg, cli, path)?;
    let engine = cli
        .engine
        .map(Into::into)
        .unwrap_or(ContainerEngine::parse(cfg.workflow.engine.as_deref())?);
    let mut opts = lint_options(&settings, cli, shellcheck::Mode::Off, &[], engine)?;
    // Live diagnostics use the editor buffer and avoid filesystem context checks,
    // registry lookups and subprocesses intended for CLI runs.
    opts.check_dockerignore = false;
    opts.check_eol = false;
    opts.check_security = false;
    opts.check_stale = false;
    opts.check_fresh_digest = false;
    opts.verify_signatures = false;
    let lines: Vec<&str> = content.split('\n').collect();
    Ok(
        linter::lint_content(content, &path.to_string_lossy(), &opts)
            .findings
            .into_iter()
            .map(|finding| to_diagnostic(finding, &lines))
            .collect(),
    )
}

fn to_diagnostic(finding: rules::Finding, lines: &[&str]) -> Diagnostic {
    let line = finding.line.saturating_sub(1).min(lines.len() - 1);
    let end_line = finding
        .end_line
        .saturating_sub(1)
        .clamp(line, lines.len() - 1);
    let line_text = lines[line].trim_end_matches('\r');
    let end_text = lines[end_line].trim_end_matches('\r');
    let start_column = if finding.column == 0 {
        line_text.len() - line_text.trim_start().len()
    } else {
        finding.column - 1
    };
    let end_column = if finding.end_column == 0 {
        end_text.len()
    } else {
        finding.end_column - 1
    };
    let start = Position::new(line as u32, utf16_column(line_text, start_column));
    let end = Position::new(end_line as u32, utf16_column(end_text, end_column));
    let severity = match finding.severity {
        rules::Severity::Error => DiagnosticSeverity::ERROR,
        rules::Severity::Warning => DiagnosticSeverity::WARNING,
        rules::Severity::Info => DiagnosticSeverity::INFORMATION,
    };
    Diagnostic::new(
        Range::new(start, end.max(start)),
        Some(severity),
        Some(NumberOrString::String(finding.rule)),
        Some("droast".into()),
        finding.message,
        None,
        None,
    )
}

fn utf16_column(line: &str, byte_column: usize) -> u32 {
    let mut end = byte_column.min(line.len());
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    line[..end].encode_utf16().count() as u32
}
