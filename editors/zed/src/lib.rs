use zed_extension_api as zed;

struct Droast;

impl zed::Extension for Droast {
    fn new() -> Self {
        Self
    }

    fn language_server_command(
        &mut self,
        _language_server_id: &zed::LanguageServerId,
        worktree: &zed::Worktree,
    ) -> zed::Result<zed::Command> {
        let executable = worktree.which("droast").ok_or(
            "Install droast on PATH or set lsp.droast.binary with the path and [\"lsp\"] arguments.",
        )?;

        Ok(zed::Command {
            command: executable,
            args: vec!["lsp".into()],
            env: worktree.shell_env(),
        })
    }
}

zed::register_extension!(Droast);
