jest.mock('fs');

import { vol } from 'memfs';
import * as fs from 'fs';
import * as path from 'path';
import { sync, TransferDirection } from '../transfer';
import localFs from '../../../core/localFs';
import TransferTask from '../../../core/transferTask';
import { FileSystem } from '../../../core/fs';

const LOCAL = path.join('/', 'local');
const REMOTE = path.join('/', 'remote');

/**
 * A filesystem that only accepts paths inside `root`. The local and the "remote" side
 * share the same in-memory disk in these tests, so without this guard a sync that
 * reads a remote path through the local filesystem (or the other way round) would
 * still appear to work.
 */
function guardedFs(root: string, overrides: Partial<Record<string, (...args: any[]) => any>> = {}): FileSystem {
  return new Proxy(localFs, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver);
      if (typeof value !== 'function') {
        return value;
      }
      return (...args: any[]) => {
        for (const arg of args) {
          if (typeof arg === 'string' && path.isAbsolute(arg) && arg !== root && !arg.startsWith(root + path.sep)) {
            throw new Error(`${String(prop)}(${arg}) called on the filesystem for ${root}`);
          }
        }
        const override = overrides[prop as string];
        return override ? override(...args) : value.apply(target, args);
      };
    },
  }) as FileSystem;
}

/** Create files with content and an mtime offset (in seconds) relative to `base`. */
const base = Date.now() - 60 * 60 * 1000;
function createFiles(files: { [filepath: string]: [string, number] }, dirs: string[] = []) {
  const json: { [x: string]: string } = {};
  Object.keys(files).forEach(p => (json[p] = files[p][0]));
  vol.fromJSON(json, '/');
  dirs.forEach(d => fs.mkdirSync(d, { recursive: true }));
  Object.keys(files).forEach(p => {
    const time = new Date(base + files[p][1] * 1000);
    fs.utimesSync(p, time, time);
  });
}

async function runAll(tasks: TransferTask[]) {
  for (const task of tasks) {
    await task.run();
  }
}

const read = (p: string) => fs.readFileSync(p, 'utf8');

describe('sync', () => {
  afterEach(() => {
    vol.reset();
  });

  test('both directions copies newer target files back with the right filesystems (ISSUES #2)', async () => {
    createFiles({
      [path.join(LOCAL, 'same.txt')]: ['local-old', 0],
      [path.join(LOCAL, 'newer-local.txt')]: ['local-new', 100],
      [path.join(LOCAL, 'only-local.txt')]: ['only-local', 0],
      [path.join(REMOTE, 'same.txt')]: ['remote-new', 100],
      [path.join(REMOTE, 'newer-local.txt')]: ['remote-old', 0],
      [path.join(REMOTE, 'only-remote.txt')]: ['only-remote', 0],
      [path.join(REMOTE, 'only-remote-dir', 'x.txt')]: ['x', 0],
    });

    const tasks: TransferTask[] = [];
    await sync(
      {
        srcFsPath: LOCAL,
        srcFs: guardedFs(LOCAL),
        targetFsPath: REMOTE,
        targetFs: guardedFs(REMOTE),
        transferDirection: TransferDirection.LOCAL_TO_REMOTE,
        transferOption: { bothDirections: true, preserveTargetMode: false },
      },
      t => tasks.push(t)
    );
    await runAll(tasks);

    expect(read(path.join(LOCAL, 'same.txt'))).toBe('remote-new');
    expect(read(path.join(REMOTE, 'newer-local.txt'))).toBe('local-new');
    expect(read(path.join(REMOTE, 'only-local.txt'))).toBe('only-local');
    expect(read(path.join(LOCAL, 'only-remote.txt'))).toBe('only-remote');
    expect(read(path.join(LOCAL, 'only-remote-dir', 'x.txt'))).toBe('x');

    const reversed = tasks.filter(t => t.transferType === TransferDirection.REMOTE_TO_LOCAL);
    expect(reversed.map(t => t.targetFsPath).sort()).toEqual(
      [path.join(LOCAL, 'only-remote-dir', 'x.txt'), path.join(LOCAL, 'only-remote.txt'), path.join(LOCAL, 'same.txt')].sort()
    );
  });

  test('a source folder that cannot be listed aborts the sync and deletes nothing (ISSUES #1)', async () => {
    createFiles({
      [path.join(LOCAL, 'a.txt')]: ['a', 0],
      [path.join(LOCAL, 'sub', 'b.txt')]: ['b', 0],
    }, [REMOTE]);

    const tasks: TransferTask[] = [];
    await expect(
      sync(
        {
          srcFsPath: path.join(REMOTE, 'missing'),
          srcFs: guardedFs(REMOTE),
          targetFsPath: LOCAL,
          targetFs: guardedFs(LOCAL),
          transferDirection: TransferDirection.REMOTE_TO_LOCAL,
          transferOption: { delete: true, preserveTargetMode: false },
        },
        t => tasks.push(t)
      )
    ).rejects.toThrow(/Can't list/);

    expect(tasks).toHaveLength(0);
    expect(read(path.join(LOCAL, 'a.txt'))).toBe('a');
    expect(read(path.join(LOCAL, 'sub', 'b.txt'))).toBe('b');
  });

  test('deletions are finished when sync resolves, and ignored files are kept (ISSUES #8)', async () => {
    createFiles({
      [path.join(LOCAL, 'a.txt')]: ['a', 0],
      [path.join(REMOTE, 'a.txt')]: ['a', 0],
      [path.join(REMOTE, 'extra.txt')]: ['extra', 0],
      [path.join(REMOTE, 'keep.txt')]: ['keep', 0],
    });

    const deleted = await sync(
      {
        srcFsPath: LOCAL,
        srcFs: guardedFs(LOCAL),
        targetFsPath: REMOTE,
        targetFs: guardedFs(REMOTE),
        transferDirection: TransferDirection.LOCAL_TO_REMOTE,
        transferOption: {
          delete: true,
          preserveTargetMode: false,
          ignore: (p: string) => p.endsWith('keep.txt'),
        },
      },
      () => undefined
    );

    expect(deleted.map(f => f.name)).toEqual(['extra.txt']);
    expect(fs.existsSync(path.join(REMOTE, 'extra.txt'))).toBe(false);
    expect(fs.existsSync(path.join(REMOTE, 'keep.txt'))).toBe(true);
  });

  test('a failing deletion is reported instead of being lost (ISSUES #8)', async () => {
    createFiles({
      [path.join(LOCAL, 'a.txt')]: ['a', 0],
      [path.join(REMOTE, 'a.txt')]: ['a', 0],
      [path.join(REMOTE, 'extra.txt')]: ['extra', 0],
    });

    await expect(
      sync(
        {
          srcFsPath: LOCAL,
          srcFs: guardedFs(LOCAL),
          targetFsPath: REMOTE,
          targetFs: guardedFs(REMOTE, {
            unlink: () => Promise.reject(new Error('Permission denied')),
          }),
          transferDirection: TransferDirection.LOCAL_TO_REMOTE,
          transferOption: { delete: true, preserveTargetMode: false },
        },
        () => undefined
      )
    ).rejects.toThrow('Permission denied');
  });
});
