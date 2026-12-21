const path = require('path');

jest.mock('vscode', () => ({
  RelativePattern: jest.fn(),
  workspace: { createFileSystemWatcher: jest.fn() },
}));
jest.mock('../src/app', () => ({}));
jest.mock('../src/logger', () => ({ default: { info: jest.fn() } }));
jest.mock('../src/helper', () => require('../src/helper/file'));
jest.mock('../src/modules/serviceManager', () => ({ getRunningTransformTasks: () => [] }));
jest.mock('../src/fileHandlers', () => ({ upload: jest.fn(), removeRemote: jest.fn() }));
jest.mock('fs-extra', () => ({ lstat: jest.fn() }));

const { workspace } = require('vscode');
const { lstat } = require('fs-extra');
const { upload, removeRemote } = require('../src/fileHandlers');
const watcher = require('../src/modules/fileWatcher').default;
const base = path.resolve('workspace');
const uri = (...parts) => ({ scheme: 'file', fsPath: path.join(base, ...parts) });
const events = {};

beforeAll(() => {
  jest.useFakeTimers({ doNotFake: ['performance', 'setImmediate'] });
  workspace.createFileSystemWatcher.mockReturnValue({
    onDidCreate: fn => (events.create = fn),
    onDidChange: fn => (events.change = fn),
    onDidDelete: fn => (events.delete = fn),
    dispose: jest.fn(),
  });
  watcher.create(base, { files: '**/*', autoUpload: true, autoDelete: true });
});

afterAll(() => {
  watcher.dispose(base);
  jest.useRealTimers();
});

beforeEach(() => {
  jest.clearAllMocks();
});

function flush() {
  jest.runAllTimers();
  return new Promise(resolve => setImmediate(resolve));
}

test('ignore root events but upload the changed file', async () => {
  lstat.mockResolvedValue({ isDirectory: () => false });
  events.create(uri());
  events.change({ ...uri(), fsPath: base + path.sep });
  events.delete(uri());
  events.change(uri('file.txt'));
  await flush();
  expect(upload.mock.calls).toEqual([[uri('file.txt'), { skipDir: true }]]);
  expect(removeRemote).not.toHaveBeenCalled();
});

test('keep a folder creation but ignore folder changes', async () => {
  lstat.mockResolvedValue({ isDirectory: () => true });
  events.change(uri('existing'));
  events.create(uri('new'));
  events.change(uri('new'));
  await flush();
  expect(upload.mock.calls).toEqual([[uri('new'), { skipDir: false }]]);
});

test('creating a file never authorizes a recursive upload', async () => {
  lstat.mockResolvedValue({ isDirectory: () => false });
  events.create(uri('new.txt'));
  await flush();
  expect(upload).toHaveBeenCalledWith(uri('new.txt'), { skipDir: true });
});

test('ignore vanished files and paths outside the watched folder', async () => {
  lstat.mockRejectedValueOnce(Object.assign(new Error(), { code: 'ENOENT' }));
  events.create(uri('temp.lock'));
  events.delete(uri('..', 'workspace-other', 'file'));
  events.delete(uri('old.txt'));
  await flush();
  expect(upload).not.toHaveBeenCalled();
  expect(removeRemote.mock.calls).toEqual([[uri('old.txt')]]);
});
