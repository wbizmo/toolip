const vscode = require('vscode');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const severities = ['critical', 'high', 'medium', 'low', 'info'];
const supported = new Set([
  'javascript',
  'javascriptreact',
  'typescript',
  'typescriptreact'
]);
function contained(root, file) {
  const rel = path.relative(root, file);
  return (
    !path.isAbsolute(rel) && rel !== '..' && !rel.startsWith('..' + path.sep)
  );
}
function trustedExecutable(value) {
  if (typeof value !== 'string' || !path.isAbsolute(value))
    throw new Error('Configure an absolute trusted installation path');
  const real = fs.realpathSync(value);
  if (
    !fs.statSync(real).isFile() ||
    (vscode.workspace.workspaceFolders ?? []).some(
      (folder) =>
        folder.uri.scheme === 'file' &&
        contained(fs.realpathSync(folder.uri.fsPath), real)
    )
  )
    throw new Error('Scanner executable must be outside all workspace roots');
  return real;
}
function globalSetting(key) {
  const c = vscode.workspace.getConfiguration('toolip').inspect(key);
  return c?.globalValue ?? c?.defaultValue;
}
function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('toolip');
  const status = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Left,
    10
  );
  let timer,
    child,
    sequence = 0;
  function cancel() {
    sequence++;
    clearTimeout(timer);
    if (child) {
      child.kill();
      child = undefined;
    }
  }
  function schedule(document) {
    cancel();
    if (
      !document ||
      !vscode.workspace.isTrusted ||
      document.uri.scheme !== 'file' ||
      !supported.has(document.languageId)
    )
      return;
    const folder = vscode.workspace.getWorkspaceFolder(document.uri);
    if (!folder || folder.uri.scheme !== 'file') return;
    diagnostics.delete(document.uri);
    const requestSequence = sequence;
    const revision = document.version;
    status.text = 'Toolip: document analysis pending';
    status.show();
    timer = setTimeout(() => {
      if (
        sequence !== requestSequence ||
        document.version !== revision ||
        document.isClosed
      )
        return;
      let node, cli, relative, text;
      try {
        node = trustedExecutable(globalSetting('nodePath'));
        cli = trustedExecutable(globalSetting('cliPath'));
        relative = path
          .relative(folder.uri.fsPath, document.uri.fsPath)
          .split(path.sep)
          .join('/');
        if (!contained(folder.uri.fsPath, document.uri.fsPath))
          throw new Error('Outside project');
        text = document.getText();
        if (Buffer.byteLength(text) > 262144)
          throw new Error('Document too large');
      } catch {
        status.text =
          'Toolip: local scanner not configured or unsupported document';
        return;
      }
      const env = {
        PATH: process.env.PATH ?? '',
        HOME: os.homedir(),
        USERPROFILE: process.env.USERPROFILE ?? os.homedir(),
        SystemRoot: process.env.SystemRoot ?? ''
      };
      const worker = spawn(node, [cli, 'editor-diagnostics'], {
        shell: false,
        cwd: path.dirname(cli),
        env,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'ignore']
      });
      child = worker;
      let length = 0,
        parts = [];
      const deadline = setTimeout(() => {
        worker.kill();
      }, 8000);
      worker.stdout.on('data', (chunk) => {
        length += chunk.length;
        if (length > 1024 * 1024) {
          worker.kill();
          return;
        }
        parts.push(chunk);
      });
      worker.stdin.on('error', () => {});
      worker.on('error', () => {
        clearTimeout(deadline);
        if (sequence === requestSequence)
          status.text = 'Toolip: local scanner unavailable';
      });
      worker.on('close', (code) => {
        clearTimeout(deadline);
        if (child === worker) child = undefined;
        if (
          sequence !== requestSequence ||
          document.version !== revision ||
          document.isClosed
        )
          return;
        try {
          if (code !== 0 || length > 1024 * 1024)
            throw new Error('Incomplete analysis');
          const reply = JSON.parse(Buffer.concat(parts).toString('utf8'));
          const result = reply.result;
          if (
            reply.jsonrpc !== '2.0' ||
            reply.id !== requestSequence ||
            result?.protocolVersion !== 1 ||
            result.revision !== revision ||
            result.scope !== 'document' ||
            !Array.isArray(result.diagnostics) ||
            result.diagnostics.length > 500
          )
            throw new Error('Invalid response');
          const minimum = severities.indexOf(globalSetting('minimumSeverity'));
          const entries = [];
          for (const d of result.diagnostics) {
            const rank = severities.indexOf(d.severity);
            if (
              rank < 0 ||
              rank > minimum ||
              !Number.isSafeInteger(d.line) ||
              !Number.isSafeInteger(d.column) ||
              d.line < 1 ||
              d.line > document.lineCount ||
              typeof d.message !== 'string' ||
              d.message.length > 256 ||
              typeof d.ruleId !== 'string'
            )
              continue;
            const line = d.line - 1;
            const column = Math.min(
              Math.max(0, d.column - 1),
              document.lineAt(line).text.length
            );
            const range = new vscode.Range(
              line,
              column,
              line,
              Math.min(column + 1, document.lineAt(line).text.length)
            );
            const entry = new vscode.Diagnostic(
              range,
              d.message,
              rank <= 1
                ? vscode.DiagnosticSeverity.Error
                : rank === 2
                  ? vscode.DiagnosticSeverity.Warning
                  : vscode.DiagnosticSeverity.Information
            );
            entry.source = 'Toolip (document scope)';
            entry.code = d.ruleId;
            entries.push(entry);
          }
          diagnostics.set(document.uri, entries);
          status.text = result.truncated
            ? 'Toolip: document findings truncated'
            : 'Toolip: document checked; project not evaluated';
        } catch {
          diagnostics.delete(document.uri);
          status.text = 'Toolip: document analysis incomplete';
        }
      });
      worker.stdin.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: requestSequence,
          method: 'toolip/diagnostics',
          params: { protocolVersion: 1, document: relative, revision, text }
        })
      );
    }, 350);
  }
  const refresh = () => schedule(vscode.window.activeTextEditor?.document);
  context.subscriptions.push(
    diagnostics,
    status,
    { dispose: cancel },
    vscode.window.onDidChangeActiveTextEditor(refresh),
    vscode.workspace.onDidChangeTextDocument((event) => {
      if (event.document === vscode.window.activeTextEditor?.document)
        schedule(event.document);
    }),
    vscode.workspace.onDidCloseTextDocument((document) => {
      diagnostics.delete(document.uri);
      if (document === vscode.window.activeTextEditor?.document) cancel();
    }),
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (event.affectsConfiguration('toolip')) {
        diagnostics.clear();
        refresh();
      }
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(refresh)
  );
  refresh();
}
module.exports = { activate };
