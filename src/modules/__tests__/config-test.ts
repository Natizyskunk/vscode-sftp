jest.mock('vscode', () => {
  const base = require('../../../test/helper/vscodeWithUri');
  class RelativePattern {
    constructor(public base: string, public pattern: string) {
      // Like VS Code: a pattern is required.
      if (typeof pattern !== 'string') throw new Error('Invalid pattern');
    }
  }
  const watcher = () => ({ onDidCreate: jest.fn(), onDidChange: jest.fn(), onDidDelete: jest.fn(), dispose: jest.fn() });
  const workspace = new Proxy({ createFileSystemWatcher: jest.fn(watcher) }, { get: (o, k) => (k in o ? o[k] : base.workspace[k]) });
  const overrides = { RelativePattern, workspace };
  return new Proxy(overrides, { get: (o, key) => (key in o ? o[key] : base[key]) });
});
jest.mock('../../helper/error', () => ({ reportError: jest.fn() }));

import * as path from 'path';
import { Uri, workspace } from 'vscode';
import { maskConfig, createFileService, getAllFileService, disposeFileService } from '../serviceManager';
import watcherService from '../fileWatcher';
import { isConfigFileIn } from '../../helper/file';
import { reportError } from '../../helper/error';

describe('logging configs (ISSUES #14)', () => {
  test('credentials are masked at any depth', () => {
    const masked = maskConfig({
      host: 'h',
      username: 'me',
      password: 'top',
      profiles: { prod: { password: 'prod-secret', host: 'p' } },
      hop: [{ host: 'jump', username: 'j', passphrase: 'pp' }],
      interactiveAuth: ['otp'],
    });
    expect(JSON.stringify(masked)).not.toMatch(/top|prod-secret|pp|otp|"me"|"j"/);
    expect(masked.profiles.prod.host).toBe('p');
    expect(masked.hop[0].host).toBe('jump');
  });
});

describe('watcher config without `files` (ISSUES #15)', () => {
  test('does not throw and watches nothing', () => {
    expect(() => watcherService.create('/project', { autoUpload: true } as any)).not.toThrow();
    expect(workspace.createFileSystemWatcher).not.toHaveBeenCalled();
    watcherService.dispose('/project');
  });

  test('with a pattern a watcher is created', () => {
    watcherService.create('/project', { files: '**/*', autoUpload: true } as any);
    expect(workspace.createFileSystemWatcher).toHaveBeenCalledTimes(1);
    watcherService.dispose('/project');
  });
});

describe('which files are the config (ISSUES #16)', () => {
  const root = path.join('/', 'work', 'project');
  test.each([
    [path.join(root, '.vscode', 'sftp.json'), true],
    [path.join(root, 'fixtures', 'sftp.json'), false],
    [path.join(root, 'sub', '.vscode', 'sftp.json'), false],
  ])('%s -> %s', (file, expected) => {
    expect(isConfigFileIn(Uri.file(file), root)).toBe(expected);
  });

  test('a file outside any workspace folder is not the config', () => {
    expect(isConfigFileIn(Uri.file(path.join(root, '.vscode', 'sftp.json')), undefined)).toBe(false);
  });
});

describe('two configs with the same context (ISSUES #39)', () => {
  afterEach(() => getAllFileService().forEach(disposeFileService));

  test('the user is told and the first service is disposed, not orphaned', () => {
    const config = { host: 'h', username: 'u', remotePath: '/' };
    const first = createFileService({ ...config, name: 'first' }, '/ws');
    const dispose = jest.spyOn(first, 'dispose');
    createFileService({ ...config, name: 'second' }, '/ws');

    expect(reportError).toHaveBeenCalledWith(expect.objectContaining({ message: expect.stringMatching(/same context/) }));
    expect(dispose).toHaveBeenCalled();
    expect(getAllFileService().map(s => s.name)).toEqual(['second']);
  });
});

describe('status bar menu', () => {
  afterEach(() => getAllFileService().forEach(disposeFileService));

  test('is rebuilt when a service is created or removed', () => {
    const app = require('../../app').default;
    const refresh = jest.spyOn(app.sftpBarItem, 'refreshTooltip');
    const service = createFileService({ host: 'h', username: 'u', remotePath: '/', profiles: { dev: {} } }, '/menu');
    expect(refresh).toHaveBeenCalledTimes(1);
    disposeFileService(service);
    expect(refresh).toHaveBeenCalledTimes(2);
  });
});
