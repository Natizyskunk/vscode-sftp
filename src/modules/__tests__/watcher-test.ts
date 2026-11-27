const mockHandlers: Record<string, (uri: any) => void> = {};
const mockGitExtension: { value: any } = { value: undefined };
jest.mock('vscode', () => {
  const base = require('../../../test/helper/vscodeWithUri');
  class RelativePattern {
    constructor(public base: string, public pattern: string) {}
  }
  const watcher = () => ({
    onDidCreate: (h: any) => (mockHandlers.create = h),
    onDidChange: (h: any) => (mockHandlers.change = h),
    onDidDelete: (h: any) => (mockHandlers.delete = h),
    dispose: jest.fn(),
  });
  const workspace = new Proxy({ createFileSystemWatcher: watcher }, { get: (o, k) => (k in o ? o[k] : base.workspace[k]) });
  const extensions = { getExtension: () => mockGitExtension.value };
  const overrides = { RelativePattern, workspace, extensions };
  return new Proxy(overrides, { get: (o, key) => (key in o ? o[key] : base[key]) });
});
jest.mock('../../fileHandlers', () => ({ upload: jest.fn(() => Promise.resolve()), removeRemote: jest.fn(() => Promise.resolve()) }));
jest.mock('../serviceManager', () => ({ getRunningTransformTasks: () => [] }));
jest.mock('../git/git', () => ({}), { virtual: true });

import { Uri } from 'vscode';
import { upload } from '../../fileHandlers';
import watcherService from '../fileWatcher';
import { markHandled, wasHandledRecently } from '../recentWrites';
import { getGitService } from '../git';

const settle = () => new Promise(resolve => setTimeout(resolve, 700)); // past the 550 ms debounce

describe('recentWrites', () => {
  test('forgets a path after a few seconds', () => {
    markHandled('/p/a.txt', 1000);
    expect(wasHandledRecently('/p/a.txt', 2000)).toBe(true);
    expect(wasHandledRecently('/p/a.txt', 10000)).toBe(false);
    expect(wasHandledRecently('/p/other.txt', 2000)).toBe(false);
  });
});

describe('file watcher', () => {
  beforeEach(() => {
    (upload as jest.Mock).mockClear();
    watcherService.create('/p', { files: '**/*', autoUpload: true, autoDelete: false });
  });
  afterEach(() => watcherService.dispose('/p'));

  test('several events for one file upload it once (ISSUES #28)', async () => {
    mockHandlers.create(Uri.file('/p/a.txt'));
    mockHandlers.change(Uri.file('/p/a.txt'));
    mockHandlers.change(Uri.file('/p/a.txt'));
    await settle();
    expect((upload as jest.Mock).mock.calls.map(([uri]) => uri.fsPath)).toEqual(['/p/a.txt']);
  });

  test('files the extension just wrote or uploaded are skipped (ISSUES #28, #29)', async () => {
    markHandled('/p/downloaded.txt');
    mockHandlers.change(Uri.file('/p/downloaded.txt'));
    mockHandlers.change(Uri.file('/p/edited.txt'));
    await settle();
    expect((upload as jest.Mock).mock.calls.map(([uri]) => uri.fsPath)).toEqual(['/p/edited.txt']);
  });
});

describe('Git extension (ISSUES #52)', () => {
  test('a disabled Git extension gives a clear error', async () => {
    mockGitExtension.value = undefined;
    await expect(getGitService()).rejects.toThrow(/Git extension is disabled/);
  });

  test('an inactive Git extension is activated first', async () => {
    const api = { repositories: [] };
    mockGitExtension.value = { isActive: false, activate: jest.fn(async () => ({ getAPI: () => api })) };
    await expect(getGitService()).resolves.toBe(api);
    expect(mockGitExtension.value.activate).toHaveBeenCalled();
  });
});
