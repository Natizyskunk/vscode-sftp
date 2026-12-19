import * as fs from 'fs';
import * as fse from 'fs-extra';
import * as os from 'os';
import * as path from 'path';
import { toRemotePath } from '../paths';

describe('toRemotePath', () => {
  let root: string;
  let dir: string;

  beforeAll(() => {
    // canonical long path: on Windows os.tmpdir() can be an 8.3 short name
    root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'sftp-paths-')));
    dir = path.join(root, 'CaseDir');
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, 'a.txt'), 'a');
  });

  afterAll(() => {
    fse.removeSync(root);
  });

  test('maps an existing file', () => {
    expect(toRemotePath(path.join(dir, 'a.txt'), root, '/remote')).toBe('/remote/CaseDir/a.txt');
  });

  test('maps a file that no longer exists locally (watcher autoDelete)', () => {
    expect(toRemotePath(path.join(dir, 'deleted.txt'), root, '/remote')).toBe('/remote/CaseDir/deleted.txt');
  });

  test('maps a path whose folders do not exist yet (download target)', () => {
    expect(toRemotePath(path.join(dir, 'new', 'sub', 'b.txt'), root, '/remote')).toBe('/remote/CaseDir/new/sub/b.txt');
  });

  if (process.platform === 'win32' || process.platform === 'darwin') {
    test('fixes the casing of the existing part of a missing path', () => {
      const wrongCase = path.join(root, 'casedir', 'deleted.txt');
      expect(toRemotePath(wrongCase, root, '/remote')).toBe('/remote/CaseDir/deleted.txt');
    });
  }
});
