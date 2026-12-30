#![cfg(not(target_family = "wasm"))]

use lsp_server::Message;
use serde_json::{json, Value};
use std::io::BufReader;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

#[test]
fn editor_diagnostics_follow_buffer_changes_and_clear_on_close() {
    let root = std::env::temp_dir().join(format!("droast lsp test {}", std::process::id()));
    let project = root.join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join(".droast.toml"),
        "[severity-overrides]\nDF086 = \"warning\"\n",
    )
    .unwrap();
    let uri = url::Url::from_file_path(project.join("Dockerfile")).unwrap();
    let uri = uri.as_str();
    let mut child = Command::new(env!("CARGO_BIN_EXE_droast"))
        .arg("lsp")
        .current_dir(&root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let (sender, receiver) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        while let Some(message) = Message::read(&mut stdout).unwrap() {
            if sender.send(serde_json::to_value(message).unwrap()).is_err() {
                break;
            }
        }
    });
    let mut send = |value: Value| {
        let message: Message = serde_json::from_value(value).unwrap();
        message.write(&mut stdin).unwrap();
    };
    let read = || receiver.recv_timeout(Duration::from_secs(10)).unwrap();

    send(json!({"id": 1, "method": "initialize", "params": {"capabilities": {}}}));
    let response = read();
    assert_eq!(response["id"], 1);
    assert_eq!(
        response["result"]["capabilities"]["textDocumentSync"]["change"],
        1
    );
    send(json!({"method": "initialized", "params": {}}));

    let prefix = "FROM alpine:😀";
    let text = format!("{prefix}${{TAG}}\r\n");
    send(json!({
        "method": "textDocument/didOpen",
        "params": {"textDocument": {
            "uri": uri, "languageId": "dockerfile", "version": 1, "text": text
        }}
    }));
    let opened = read();
    assert_eq!(opened["method"], "textDocument/publishDiagnostics");
    assert_eq!(opened["params"]["version"], 1);
    let finding = opened["params"]["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["code"] == "DF086")
        .expect("unsaved FROM should be linted");
    assert_eq!(finding["severity"], 2);
    assert_eq!(
        finding["range"]["start"]["character"],
        prefix.encode_utf16().count()
    );

    send(json!({
        "method": "textDocument/didChange",
        "params": {
            "textDocument": {"uri": uri, "version": 2},
            "contentChanges": [{"text": "FROM scratch\n"}]
        }
    }));
    let changed = read();
    assert_eq!(changed["params"]["version"], 2);
    assert_eq!(changed["params"]["diagnostics"], json!([]));

    send(json!({
        "method": "textDocument/didClose",
        "params": {"textDocument": {"uri": uri}}
    }));
    assert_eq!(read()["params"]["diagnostics"], json!([]));
    send(json!({"id": 2, "method": "shutdown"}));
    assert_eq!(read()["id"], 2);
    send(json!({"method": "exit"}));
    drop(stdin);
    assert!(child.wait().unwrap().success());
    reader.join().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
