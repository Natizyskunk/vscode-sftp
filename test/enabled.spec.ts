// The extension is active in every window (onStartupFinished). The status bar item and
// `sftp.enabled` (Remote Explorer, menu items) must only show while a config is loaded.
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

jest.mock('vscode', () => {
  const base = require('./helper/vscodeWithUri');
  const folders: any[] = [];
  const statusBarItem = { text: '', tooltip: '', show: jest.fn(), hide: jest.fn(), dispose: jest.fn() };
  const configWatchers: any[] = [];
  const disposable = () => ({ dispose() {} });
  const workspace = {
    workspaceFolders: folders,
    getWorkspaceFolder: (uri: any) => folders.find(f => uri.fsPath.startsWith(f.uri.fsPath + path.sep)),
    getConfiguration: () => ({ get: () => undefined }),
    onDidChangeWorkspaceFolders: disposable,
    onDidSaveTextDocument: disposable,
    onDidOpenTextDocument: disposable,
    createFileSystemWatcher: jest.fn((pattern: string) => {
      const watcher: any = { pattern, dispose() {} };
      for (const event of ['Create', 'Change', 'Delete']) {
        watcher[`onDid${event}`] = (listener: any) => {
          watcher[event.toLowerCase()] = listener;
          return disposable();
        };
      }
      configWatchers.push(watcher);
      return watcher;
    }),
  };
  const overrides = {
    workspace,
    window: new Proxy(
      { createStatusBarItem: () => statusBarItem, createOutputChannel: () => ({ appendLine() {}, show() {}, hide() {}, dispose() {} }) },
      { get: (o, k) => (k in o ? o[k] : base.window[k]) }
    ),
    commands: new Proxy({ executeCommand: jest.fn(() => Promise.resolve()) }, { get: (o, k) => (k in o ? o[k] : base.commands[k]) }),
    StatusBarAlignment: { Left: 1 },
    MarkdownString: class {
      value = '';
      isTrusted = false;
      supportThemeIcons = false;
      appendMarkdown(text: string) {
        this.value += text;
        return this;
      }
    },
    __test: { folders, statusBarItem, configWatchers },
  };
  return new Proxy(overrides, { get: (o, key) => (key in o ? o[key] : base[key]) });
});
jest.mock('../src/helper/error', () => ({ reportError: jest.fn() }));

const CONFIG = JSON.stringify({ host: 'h', username: 'u', remotePath: '/' });

let dir: string;
let vscode: any;
let t: any;

function enabledCalls(): boolean[] {
  return vscode.commands.executeCommand.mock.calls.filter(c => c[0] === 'setContext' && c[1] === 'sftp.enabled').map(c => c[2]);
}

async function waitFor(check: () => boolean) {
  for (let i = 0; i < 100 && !check(); i++) {
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  expect(check()).toBe(true);
}

async function activate() {
  const extension = require('../src/extension');
  await extension.activate({ subscriptions: [] });
  return extension;
}

beforeEach(() => {
  jest.resetModules();
  vscode = require('vscode');
  t = vscode.__test;
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sftp-enabled-'));
  t.folders.push({ uri: vscode.Uri.file(dir), name: 'ws', index: 0 });
});

afterEach(() => {
  require('../src/extension').deactivate();
  fs.rmSync(dir, { recursive: true, force: true });
});

const configFile = () => path.join(dir, '.vscode', 'sftp.json');
function writeConfig() {
  fs.mkdirSync(path.join(dir, '.vscode'), { recursive: true });
  fs.writeFileSync(configFile(), CONFIG);
}
const configWatcher = () => t.configWatchers.find(w => w.pattern === '**/.vscode/sftp.json');

test('a folder without sftp.json shows nothing', async () => {
  await activate();
  expect(t.statusBarItem.show).not.toHaveBeenCalled();
  expect(enabledCalls()).not.toContain(true);
});

test('a folder with sftp.json shows the status bar item and enables the menus', async () => {
  writeConfig();
  await activate();
  expect(t.statusBarItem.show).toHaveBeenCalled();
  expect(enabledCalls()).toEqual([true]);
});

test('an sftp.json created later (e.g. by git pull) is loaded, and unloaded when deleted', async () => {
  await activate();

  writeConfig();
  configWatcher().create(vscode.Uri.file(configFile()));
  await waitFor(() => t.statusBarItem.show.mock.calls.length > 0);
  expect(enabledCalls()).toEqual([true]);

  fs.unlinkSync(configFile());
  configWatcher().delete(vscode.Uri.file(configFile()));
  expect(t.statusBarItem.hide).toHaveBeenCalled();
  expect(enabledCalls()).toEqual([true, false]);
});

test('an sftp.json outside .vscode of a workspace folder is ignored', async () => {
  await activate();
  const other = path.join(dir, 'sub', '.vscode', 'sftp.json');
  fs.mkdirSync(path.dirname(other), { recursive: true });
  fs.writeFileSync(other, CONFIG);
  configWatcher().create(vscode.Uri.file(other));
  await new Promise(resolve => setTimeout(resolve, 50));
  expect(t.statusBarItem.show).not.toHaveBeenCalled();
});
