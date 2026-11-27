// Integration tests for the SFTP layer against an in-process ssh2 SFTP server.
import * as fs from 'fs';
import * as path from 'path';
import upath from '../../src/core/upath';
import { SFTPFileSystem, FileType } from '../../src/core/fs';
import localFs from '../../src/core/localFs';
import TransferTask, { TransferDirection } from '../../src/core/transferTask';
import { createFile } from '../../src/core/fileBaseOperations';
import { tempDir, readAll, fromString, permissions } from './helpers';

import servers = require('./servers/sftpServer');
const { startServer } = servers;

// Real network round trips; give them more than jest's default 5 seconds.
jest.setTimeout(30000);

let server: any;
let root: string;
let local: string;
const R = (p: string) => path.join(root, p);

async function connect(extra: object = {}) {
  const option: any = { host: '127.0.0.1', port: server.port, username: 'user', password: 'pass', connectTimeout: 5000, ...extra };
  const sftp = new SFTPFileSystem(upath, { clientOption: option, remoteTimeOffsetInHours: 0 });
  await sftp.connect(option, { askForPasswd: async () => 'pass' });
  return sftp;
}

function transfer(src: string, srcFs, target: string, targetFs, direction: TransferDirection, option = {}) {
  return new TransferTask(
    { fsPath: src, fileSystem: srcFs },
    { fsPath: target, fileSystem: targetFs },
    {
      fileType: FileType.File,
      transferDirection: direction,
      transferOption: { atime: 0, mtime: 0, preserveTargetMode: false, fallbackMode: 0o644, ...option } as any,
    }
  ).run();
}

beforeAll(async () => {
  root = tempDir('sftp-root');
  server = await startServer(root);
});

afterAll(async () => {
  await server.close();
});

beforeEach(() => {
  local = tempDir('sftp-local');
});

describe('SFTPFileSystem', () => {
  let sftp: SFTPFileSystem;
  beforeEach(async () => {
    sftp = await connect();
  });
  afterEach(() => sftp.end());

  test('rejects a wrong password', async () => {
    await expect(connect({ password: 'wrong' })).rejects.toThrow(/authentication/i);
  });

  test('basic file operations', async () => {
    await sftp.ensureDir('/basic/a/b');
    expect(fs.statSync(R('basic/a/b')).isDirectory()).toBe(true);

    await sftp.put(fromString('hello'), '/basic/a/b/hello.txt');
    expect(fs.readFileSync(R('basic/a/b/hello.txt'), 'utf8')).toBe('hello');

    const entry = (await sftp.list('/basic/a/b')).find(e => e.name === 'hello.txt')!;
    expect(entry).toMatchObject({ type: FileType.File, size: 5, fspath: '/basic/a/b/hello.txt' });
    expect((await sftp.lstat('/basic/a')).type).toBe(FileType.Directory);
    expect(await readAll(await sftp.get('/basic/a/b/hello.txt'))).toBe('hello');

    await sftp.chmod('/basic/a/b/hello.txt', 0o640);
    expect(permissions(R('basic/a/b/hello.txt'))).toBe(0o640);

    const fd = await sftp.open('/basic/a/b/hello.txt', 'r');
    await sftp.futimes(fd, 1600000000, 1600000000);
    await sftp.close(fd);
    expect(Math.floor(fs.statSync(R('basic/a/b/hello.txt')).mtimeMs / 1000)).toBe(1600000000);

    await sftp.rename('/basic/a/b/hello.txt', '/basic/a/b/renamed.txt');
    expect(fs.existsSync(R('basic/a/b/renamed.txt'))).toBe(true);
    await sftp.unlink('/basic/a/b/renamed.txt');
    expect(fs.existsSync(R('basic/a/b/renamed.txt'))).toBe(false);

    await sftp.rmdir('/basic', true);
    expect(fs.existsSync(R('basic'))).toBe(false);
  });

  test('a 2 MB file survives a round trip', async () => {
    const big = 'x'.repeat(2 * 1024 * 1024);
    await sftp.put(fromString(big), '/big.bin');
    expect((await readAll(await sftp.get('/big.bin'))).length).toBe(big.length);
  });

  test('get() of a missing file rejects', async () => {
    await expect(sftp.get('/nope.txt')).rejects.toThrow();
  });

  test('New File does not overwrite an existing file (ISSUES #32)', async () => {
    fs.writeFileSync(R('.htaccess'), 'rules');
    await createFile('/.htaccess', sftp, {});
    expect(fs.readFileSync(R('.htaccess'), 'utf8')).toBe('rules');
  });

  test('readFile with an encoding returns text (ISSUES #59)', async () => {
    fs.writeFileSync(R('text.txt'), 'æøå');
    await expect(sftp.readFile('/text.txt', { encoding: 'utf8' })).resolves.toBe('æøå');
  });

  test('New File creates an empty file and does not hang (ISSUES #68)', async () => {
    await createFile('/new-file.txt', sftp, {});
    expect(fs.statSync(R('new-file.txt')).size).toBe(0);
  });
});

describe('TransferTask over SFTP', () => {
  let sftp: SFTPFileSystem;
  beforeEach(async () => {
    sftp = await connect();
    fs.mkdirSync(R('t'), { recursive: true });
    fs.writeFileSync(path.join(local, 'up.txt'), 'first');
  });
  afterEach(() => sftp.end());

  test('upload, upload with useTempFile keeping the target mode, and download', async () => {
    await transfer(path.join(local, 'up.txt'), localFs, '/t/up.txt', sftp, TransferDirection.LOCAL_TO_REMOTE);
    expect(fs.readFileSync(R('t/up.txt'), 'utf8')).toBe('first');

    fs.chmodSync(R('t/up.txt'), 0o755);
    fs.writeFileSync(path.join(local, 'up.txt'), 'second');
    await transfer(path.join(local, 'up.txt'), localFs, '/t/up.txt', sftp, TransferDirection.LOCAL_TO_REMOTE, {
      preserveTargetMode: true,
      useTempFile: true,
    });
    expect(fs.readFileSync(R('t/up.txt'), 'utf8')).toBe('second');
    expect(permissions(R('t/up.txt'))).toBe(0o755);
    expect(fs.existsSync(R('t/up.txt.new'))).toBe(false);

    await transfer('/t/up.txt', sftp, path.join(local, 'down.txt'), localFs, TransferDirection.REMOTE_TO_LOCAL);
    expect(fs.readFileSync(path.join(local, 'down.txt'), 'utf8')).toBe('second');
  });

  test('a missing source leaves the target untouched in both directions (ISSUES #6)', async () => {
    fs.writeFileSync(R('t/keep.txt'), 'remote');
    await expect(
      transfer(path.join(local, 'missing.txt'), localFs, '/t/keep.txt', sftp, TransferDirection.LOCAL_TO_REMOTE)
    ).rejects.toMatchObject({ code: 'ENOENT' });
    expect(fs.readFileSync(R('t/keep.txt'), 'utf8')).toBe('remote');

    await expect(
      transfer('/t/missing.txt', sftp, path.join(local, 'up.txt'), localFs, TransferDirection.REMOTE_TO_LOCAL)
    ).rejects.toThrow();
    expect(fs.readFileSync(path.join(local, 'up.txt'), 'utf8')).toBe('first');
  });
});

describe('limitOpenFilesOnRemote (ISSUES #4)', () => {
  beforeAll(() => {
    fs.mkdirSync(R('many'), { recursive: true });
    for (let i = 0; i < 200; i++) fs.writeFileSync(R(`many/f${i}.txt`), 'x'.repeat(10000));
  });

  async function downloadAll(extra: object) {
    const sftp = await connect(extra);
    server.stats.maxOpenHandles = 0;
    const results = await Promise.all(Array.from({ length: 200 }, (_, i) => sftp.get(`/many/f${i}.txt`).then(readAll)));
    sftp.end();
    return { ok: results.every(r => r.length === 10000), maxOpen: server.stats.maxOpenHandles };
  }

  test('without a limit, 200 parallel downloads open many handles', async () => {
    const { ok, maxOpen } = await downloadAll({});
    expect(ok).toBe(true);
    expect(maxOpen).toBeGreaterThan(127);
  });

  test('with a limit of 127, the server never sees more than 127 open handles', async () => {
    const { ok, maxOpen } = await downloadAll({ limitOpenFilesOnRemote: 127 });
    expect(ok).toBe(true);
    expect(maxOpen).toBeLessThanOrEqual(127);
  });
});

describe('TCP settings', () => {
  test("the SSH connection turns off Nagle's algorithm", async () => {
    const { Client } = require('ssh2');
    const spy = jest.spyOn(Client.prototype, 'setNoDelay');
    try {
      const sftp = await connect();
      expect(spy).toHaveBeenCalledWith(true);
      sftp.end();
    } finally {
      spy.mockRestore();
    }
  });
});

describe('keyboard-interactive login in two rounds (ISSUES #31)', () => {
  const login = (extra: object, askForPasswd = jest.fn(async () => undefined as string | undefined)) => {
    const option: any = { host: '127.0.0.1', port: server.port, username: 'mfa', connectTimeout: 5000, ...extra };
    const sftp = new SFTPFileSystem(upath, { clientOption: option });
    return sftp.connect(option, { askForPasswd }).then(() => sftp);
  };

  test('predefined answers are used in order across rounds, and survive a reconnect', async () => {
    const interactiveAuth = ['pass', '123456'];
    (await login({ interactiveAuth })).end();
    expect(interactiveAuth).toEqual(['pass', '123456']);
    (await login({ interactiveAuth })).end();
  });

  test('answers that are not predefined are asked for, prompt by prompt', async () => {
    const ask = jest.fn(async (prompt: string) => (/Password/.test(prompt) ? 'pass' : '123456'));
    (await login({ interactiveAuth: true }, ask)).end();
    expect(ask.mock.calls.map(([prompt]) => prompt)).toEqual([
      expect.stringContaining('Password'),
      expect.stringContaining('Verification code'),
    ]);
  });

  test('cancelling a prompt fails the connect instead of hanging', async () => {
    await expect(login({ interactiveAuth: true }, jest.fn(async () => undefined))).rejects.toThrow('cancelled');
  });
});
