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
