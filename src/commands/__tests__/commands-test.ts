jest.mock('vscode', () => {
  const base = require('../../../test/helper/vscodeWithUri');
  const window = new Proxy({ showInformationMessage: jest.fn() }, { get: (o, key) => (key in o ? o[key] : base.window[key]) });
  const overrides = { window };
  return new Proxy(overrides, { get: (o, key) => (key in o ? o[key] : base[key]) });
});
// git.d.ts only declares types and a const enum (Status), which jest's per-file
// transpiler can't inline, so give it an empty module.
jest.mock('../../modules/git/git', () => ({ Status: {} }), { virtual: true });
jest.mock('../../host', () => ({
  ...jest.requireActual('../../host'),
  getActiveTextEditor: jest.fn(),
  showErrorMessage: jest.fn(() => Promise.resolve(undefined)),
}));

import { Uri, window } from 'vscode';
import { UResource } from '../../core';
import { getActiveTextEditor, showErrorMessage } from '../../host';
import { reportError } from '../../helper';
import { uriFromExplorerContextOrEditorContext } from '../shared';
import { validateEntryName } from '../abstract/fileCommands';
import { createCommand, createFileMultiCommand } from '../abstract/createCommand';
import { buildSshCommand, quoteArg, shellKind } from '../commandOpenSshConnection';
import { repositoryOf } from '../commandUploadChangedFiles';

const remoteFolder = () =>
  UResource.makeResource({ remote: { host: 'example.com', port: 22 }, remoteId: 7, fsPath: '/var/www' }).uri;

describe('UResource.childUri (ISSUES #26)', () => {
  const awkward = ['c++ notes.txt', 'a#b.txt', '50%.txt', 'x&y=z.txt', 'æøå.txt'];

  test.each(awkward)('local folder + %s', name => {
    expect(UResource.childUri(Uri.file('/project/dir'), name).fsPath).toBe(`/project/dir/${name}`);
  });

  test.each(awkward)('remote folder + %s', name => {
    const child = UResource.childUri(remoteFolder(), name);
    expect(UResource.isRemote(child)).toBe(true);
    expect(UResource.makeResource(child).fsPath).toBe(`/var/www/${name}`);
    expect(new URLSearchParams(decodeURIComponent(child.query)).get('remoteId')).toBe('7');
  });

  test('names that cannot be created are refused', () => {
    expect(validateEntryName('')).toBeDefined();
    expect(validateEntryName('   ')).toBeDefined();
    expect(validateEntryName('a/b')).toBeDefined();
    expect(validateEntryName('a\\b')).toBeDefined();
    expect(validateEntryName('fine.txt')).toBeUndefined();
  });
});

describe('commands called without arguments (ISSUES #25)', () => {
  test('fall back to the active editor instead of crashing', () => {
    const uri = Uri.file('/project/open.txt');
    (getActiveTextEditor as jest.Mock).mockReturnValue({ document: { uri } });
    expect(uriFromExplorerContextOrEditorContext(undefined, undefined)).toBe(uri);
  });

  test('return nothing when no editor is open', () => {
    (getActiveTextEditor as jest.Mock).mockReturnValue(undefined);
    expect(uriFromExplorerContextOrEditorContext(undefined, undefined)).toBeUndefined();
  });
});

describe('plain commands (ISSUES #9)', () => {
  test('wait for their handler and report its errors', async () => {
    (showErrorMessage as jest.Mock).mockClear();
    let finished = false;
    const TestCommand = createCommand({
      id: 'test',
      name: 'Test',
      async handleCommand() {
        await new Promise(resolve => setTimeout(resolve, 10));
        finished = true;
        throw new Error('handler failed');
      },
    });

    await new TestCommand().run();
    expect(finished).toBe(true);
    expect(showErrorMessage).toHaveBeenCalledWith('handler failed', 'Detail');
  });
});

describe('reportError (ISSUES #60)', () => {
  beforeEach(() => (showErrorMessage as jest.Mock).mockClear());

  test('an empty string aborts silently', () => {
    reportError('');
    expect(showErrorMessage).not.toHaveBeenCalled();
  });

  test('error-like objects show their message', () => {
    reportError({ message: 'from an object' });
    expect(showErrorMessage).toHaveBeenCalledWith('from an object', 'Detail');
  });

  test('other values are shown as text', () => {
    reportError(42);
    expect(showErrorMessage).toHaveBeenCalledWith('42', 'Detail');
  });
});

describe('"To All Profiles" commands (ISSUES #43)', () => {
  test.each([
    ['No', false],
    ['Yes', true],
  ])('answering %s to the confirmation runs the command: %s', async (answer, runs) => {
    (window.showInformationMessage as jest.Mock).mockResolvedValue(answer);
    const getFileTarget = jest.fn(() => undefined);
    const TestCommand = createFileMultiCommand({ id: 'sftp.upload.project.to.allProfiles', name: 'x', getFileTarget, handleFile: jest.fn() });

    await new TestCommand().run();
    expect(window.showInformationMessage).toHaveBeenCalled();
    expect(getFileTarget).toHaveBeenCalledTimes(runs ? 1 : 0);
  });
});

describe('Upload Changed Files repository (ISSUES #44)', () => {
  const repo = (root: string) => ({ rootUri: Uri.file(root) } as any);
  const git = { repositories: [repo('/work/app'), repo('/work/app/vendor/lib'), repo('/work/other')] };

  test('picks the innermost repository containing the file', () => {
    expect(repositoryOf(git, Uri.file('/work/app/vendor/lib/x.ts'))!.rootUri.fsPath).toBe('/work/app/vendor/lib');
    expect(repositoryOf(git, Uri.file('/work/app/src/x.ts'))!.rootUri.fsPath).toBe('/work/app');
  });

  test('does not match a folder that only shares a prefix', () => {
    expect(repositoryOf(git, Uri.file('/work/application/x.ts'))).toBeUndefined();
  });
});

describe('Open SSH in Terminal command line (ISSUES #45)', () => {
  test('detects the shell', () => {
    expect(shellKind('/bin/bash', 'linux')).toBe('posix');
    expect(shellKind('/usr/bin/zsh', 'darwin')).toBe('posix');
    expect(shellKind('C:\\Program Files\\PowerShell\\7\\pwsh.exe', 'win32')).toBe('powershell');
    expect(shellKind('C:\\WINDOWS\\System32\\cmd.exe', 'win32')).toBe('cmd');
    expect(shellKind('', 'win32')).toBe('powershell');
  });

  test('quotes arguments so the shell passes them through unchanged', () => {
    expect(quoteArg('/home/me/.ssh/id_rsa', 'posix')).toBe('/home/me/.ssh/id_rsa');
    expect(quoteArg("/keys/$work/it's", 'posix')).toBe("'/keys/$work/it'\\''s'");
    expect(quoteArg('C:/keys/$work', 'powershell')).toBe("'C:/keys/$work'");
    expect(quoteArg('C:/my keys/id', 'cmd')).toBe('"C:/my keys/id"');
  });

  test('builds the command without "undefined" for missing values', () => {
    expect(buildSshCommand({ host: 'example.com' }, 'posix')).toBe('ssh -t example.com');
    expect(buildSshCommand({ host: 'example.com', username: 'me', port: 2222, privateKeyPath: '/k/$x' }, 'posix'))
      .toBe("ssh -t -p 2222 -i '/k/$x' me@example.com");
  });

  test('custom parameters come last, as written', () => {
    expect(buildSshCommand({ host: 'h', username: 'u' }, 'posix', '"cd /var/www; bash"')).toBe('ssh -t u@h "cd /var/www; bash"');
  });
});
