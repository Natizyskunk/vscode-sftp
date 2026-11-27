jest.mock('fs');

import { vol } from 'memfs';
import * as fs from 'fs';
import * as path from 'path';
import localFs from '../localFs';
import TransferTask, { TransferDirection } from '../transferTask';
import { FileType } from '../fs';

const LOCAL = path.join('/', 'local');
const REMOTE = path.join('/', 'remote');

function task(src: string, target: string, direction: TransferDirection, option: object = {}) {
  return new TransferTask(
    { fsPath: src, fileSystem: localFs },
    { fsPath: target, fileSystem: localFs },
    {
      fileType: FileType.File,
      transferDirection: direction,
      transferOption: { atime: 0, mtime: 0, preserveTargetMode: false, fallbackMode: 0o644, ...option },
    }
  );
}

describe('TransferTask with a missing source (ISSUES #6)', () => {
  beforeEach(() => {
    vol.fromJSON({
      [path.join(LOCAL, 'existing.txt')]: 'local content',
      [path.join(REMOTE, 'target.txt')]: 'remote content',
    });
  });

  afterEach(() => {
    vol.reset();
  });

  const variants: Array<[string, object]> = [
    ['plain', {}],
    ['preserving the target mode', { preserveTargetMode: true }],
    ['preserving the target mode with useTempFile', { preserveTargetMode: true, useTempFile: true }],
    ['with useTempFile', { useTempFile: true }],
  ];

  test.each(variants)('upload fails without touching the target (%s)', async (_name, option) => {
    const target = path.join(REMOTE, 'target.txt');
    await expect(
      task(path.join(LOCAL, 'missing.txt'), target, TransferDirection.LOCAL_TO_REMOTE, option).run()
    ).rejects.toMatchObject({ code: 'ENOENT' });

    expect(fs.readFileSync(target, 'utf8')).toBe('remote content');
    expect(fs.existsSync(target + '.new')).toBe(false);
  });

  test('download fails without touching the local file', async () => {
    const target = path.join(LOCAL, 'existing.txt');
    await expect(
      task(path.join(REMOTE, 'missing.txt'), target, TransferDirection.REMOTE_TO_LOCAL).run()
    ).rejects.toMatchObject({ code: 'ENOENT' });

    expect(fs.readFileSync(target, 'utf8')).toBe('local content');
  });

  test('a normal upload still works', async () => {
    const target = path.join(REMOTE, 'target.txt');
    await task(path.join(LOCAL, 'existing.txt'), target, TransferDirection.LOCAL_TO_REMOTE, {
      preserveTargetMode: true,
      useTempFile: true,
    }).run();

    expect(fs.readFileSync(target, 'utf8')).toBe('local content');
    expect(fs.existsSync(target + '.new')).toBe(false);
  });
});

import { replaceFile } from '../transferTask';
import { createFile, transferSymlink } from '../fileBaseOperations';

/** localFs with some methods replaced. */
function withOverrides(overrides: Record<string, (...args: any[]) => any>): any {
  return new Proxy(localFs, {
    get(target, prop, receiver) {
      if (prop in overrides) return overrides[prop as string];
      const value = Reflect.get(target, prop, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
}

describe('cancelling (ISSUES #18)', () => {
  beforeEach(() => vol.fromJSON({ [path.join(LOCAL, 'a.txt')]: 'new', [path.join(REMOTE, 'a.txt')]: 'old' }));
  afterEach(() => vol.reset());

  test('a task cancelled before it starts does nothing', async () => {
    const t = task(path.join(LOCAL, 'a.txt'), path.join(REMOTE, 'a.txt'), TransferDirection.LOCAL_TO_REMOTE);
    t.cancel();
    await t.run();
    expect(t.isCancelled()).toBe(true);
    expect(fs.readFileSync(path.join(REMOTE, 'a.txt'), 'utf8')).toBe('old');
  });

  test('a task cancelled while its source is opening stops before touching the target', async () => {
    let release: () => void = () => undefined;
    const slowSource = withOverrides({
      get: (p: string) => new Promise(resolve => (release = () => resolve(localFs.get(p)))),
    });
    const t = new TransferTask(
      { fsPath: path.join(LOCAL, 'a.txt'), fileSystem: slowSource },
      { fsPath: path.join(REMOTE, 'a.txt'), fileSystem: localFs },
      { fileType: FileType.File, transferDirection: TransferDirection.LOCAL_TO_REMOTE, transferOption: { atime: 0, mtime: 0, preserveTargetMode: false } as any }
    );
    const running = t.run();
    await new Promise(resolve => setImmediate(resolve));
    t.cancel();
    release();
    await running;
    expect(fs.readFileSync(path.join(REMOTE, 'a.txt'), 'utf8')).toBe('old');
  });
});

describe('useTempFile (ISSUES #17, #30)', () => {
  const target = path.join(REMOTE, 'script.sh');
  beforeEach(() => {
    vol.fromJSON({ [path.join(LOCAL, 'script.sh')]: 'new', [target]: 'old' });
    fs.chmodSync(target, 0o755);
  });
  afterEach(() => vol.reset());

  test('the replaced file keeps its mode when the mode is not preserved explicitly', async () => {
    await task(path.join(LOCAL, 'script.sh'), target, TransferDirection.LOCAL_TO_REMOTE, { useTempFile: true }).run();
    expect(fs.readFileSync(target, 'utf8')).toBe('new');
    expect(fs.statSync(target).mode & 0o777).toBe(0o755); // eslint-disable-line no-bitwise
  });

  test('a failed upload leaves no temp file behind', async () => {
    const failingTarget = withOverrides({ put: () => Promise.reject(new Error('disk full')) });
    const t = new TransferTask(
      { fsPath: path.join(LOCAL, 'script.sh'), fileSystem: localFs },
      { fsPath: target, fileSystem: failingTarget },
      { fileType: FileType.File, transferDirection: TransferDirection.LOCAL_TO_REMOTE, transferOption: { atime: 0, mtime: 0, preserveTargetMode: false, useTempFile: true } as any }
    );
    await expect(t.run()).rejects.toThrow('disk full');
    expect(fs.existsSync(target + '.new')).toBe(false);
    expect(fs.readFileSync(target, 'utf8')).toBe('old');
  });
});

describe('replaceFile (ISSUES #30)', () => {
  // A server whose rename refuses to overwrite (like SFTP v3).
  const noOverwrite = (failSecondRename = false) => {
    return withOverrides({
      rename: (from: string, to: string) => {
        if (fs.existsSync(to)) return Promise.reject(new Error('exists'));
        if (failSecondRename && from.endsWith('.new')) return Promise.reject(new Error('quota exceeded'));
        return localFs.rename(from, to);
      },
    });
  };
  beforeEach(() => vol.fromJSON({ '/r/f.txt': 'old', '/r/f.txt.new': 'new' }));
  afterEach(() => vol.reset());

  test('replaces the file without leaving a backup', async () => {
    await replaceFile(noOverwrite(), '/r/f.txt.new', '/r/f.txt');
    expect(fs.readFileSync('/r/f.txt', 'utf8')).toBe('new');
    expect(fs.readdirSync('/r')).toEqual(['f.txt']);
  });

  test('puts the original back if the new file cannot be moved into place', async () => {
    await expect(replaceFile(noOverwrite(true), '/r/f.txt.new', '/r/f.txt')).rejects.toThrow('quota exceeded');
    expect(fs.readFileSync('/r/f.txt', 'utf8')).toBe('old');
  });
});

describe('New File (ISSUES #32)', () => {
  afterEach(() => vol.reset());

  test('does not overwrite an existing file', async () => {
    vol.fromJSON({ '/r/.htaccess': 'rules' });
    await createFile('/r/.htaccess', localFs, {});
    expect(fs.readFileSync('/r/.htaccess', 'utf8')).toBe('rules');
  });

  test('creates a missing file', async () => {
    vol.fromJSON({ '/r/keep': '' });
    await createFile('/r/new.txt', localFs, {});
    expect(fs.readFileSync('/r/new.txt', 'utf8')).toBe('');
  });
});

describe('symlinks (ISSUES #33)', () => {
  beforeEach(() => {
    vol.fromJSON({ '/l/target-b': 'b', '/r/target-a': 'a', '/r/plain': 'file' });
    fs.symlinkSync('/l/target-b', '/l/link');
  });
  afterEach(() => vol.reset());

  test('an existing link that points elsewhere is updated', async () => {
    fs.symlinkSync('/r/target-a', '/r/link');
    await transferSymlink('/l/link', '/r/link', localFs, localFs, {});
    expect(fs.readlinkSync('/r/link')).toBe('/l/target-b');
  });

  test('a regular file in the way is reported, not silently kept', async () => {
    await expect(transferSymlink('/l/link', '/r/plain', localFs, localFs, {})).rejects.toThrow();
  });
});
