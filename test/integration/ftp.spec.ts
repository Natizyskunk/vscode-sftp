// Integration tests for the FTP(S) layer against an in-process ftp-srv server.
import * as fs from 'fs';
import * as path from 'path';
import { Readable } from 'stream';
import upath from '../../src/core/upath';
import { FTPFileSystem, FileType } from '../../src/core/fs';
import localFs from '../../src/core/localFs';
import TransferTask, { TransferDirection } from '../../src/core/transferTask';
import { createFile } from '../../src/core/fileBaseOperations';
import { tempDir, readAll, fromString, permissions } from './helpers';

import servers = require('./servers/ftpServer');
const { startServer } = servers;

// Real network round trips; give them more than jest's default 5 seconds.
jest.setTimeout(30000);

let root: string;
const R = (p: string) => path.join(root, p);

async function connect(port: number, extra: object = {}) {
  const option: any = { host: '127.0.0.1', port, username: 'user', password: 'pass', connectTimeout: 5000, ...extra };
  const ftp = new FTPFileSystem(upath, { clientOption: option, remoteTimeOffsetInHours: 0 });
  const disconnects: string[] = [];
  ftp.onDisconnected(reason => disconnects.push(reason));
  await ftp.connect(option, { askForPasswd: async () => 'pass' });
  return { ftp, disconnects };
}

describe('FTPFileSystem', () => {
  let server: any;
  let ftp: FTPFileSystem;

  beforeAll(async () => {
    root = tempDir('ftp-root');
    server = await startServer(root);
  });
  afterAll(() => server.close());
  beforeEach(async () => {
    ({ ftp } = await connect(server.port));
  });
  afterEach(() => ftp.end());

  test('rejects a wrong password', async () => {
    await expect(connect(server.port, { password: 'wrong' })).rejects.toThrow();
  });

  test('basic file operations', async () => {
    await ftp.ensureDir('/basic/a/b');
    expect(fs.statSync(R('basic/a/b')).isDirectory()).toBe(true);
    await ftp.ensureDir('/basic/a/b'); // existing folder is fine

    await ftp.put(fromString('hello'), '/basic/a/b/hello.txt');
    expect(fs.readFileSync(R('basic/a/b/hello.txt'), 'utf8')).toBe('hello');

    const entry = (await ftp.list('/basic/a/b')).find(e => e.name === 'hello.txt')!;
    expect(entry).toMatchObject({ type: FileType.File, size: 5, fspath: '/basic/a/b/hello.txt' });
    // ftp-srv writes LIST times in UTC; like the old ftp library, they are read as local
    // time (remoteTimeOffsetInHours exists to correct that), so expect the local UTC offset.
    const utcOffset = -new Date().getTimezoneOffset() * 60 * 1000;
    expect(Math.abs(entry.mtime + utcOffset - Date.now())).toBeLessThan(2 * 60 * 1000);
    expect((await ftp.lstat('/basic/a')).type).toBe(FileType.Directory);
    expect(await readAll(await ftp.get('/basic/a/b/hello.txt'))).toBe('hello');

    await ftp.chmod('/basic/a/b/hello.txt', 0o640);
    expect(permissions(R('basic/a/b/hello.txt'))).toBe(0o640);

    await ftp.rename('/basic/a/b/hello.txt', '/basic/a/b/renamed.txt');
    expect(fs.existsSync(R('basic/a/b/renamed.txt'))).toBe(true);
    await ftp.unlink('/basic/a/b/renamed.txt');
    expect(fs.existsSync(R('basic/a/b/renamed.txt'))).toBe(false);

    await ftp.rmdir('/basic', true);
    expect(fs.existsSync(R('basic'))).toBe(false);
  });

  test('New File does not overwrite an existing dotfile (ISSUES #32)', async () => {
    fs.writeFileSync(R('.htaccess'), 'rules');
    await createFile('/.htaccess', ftp, {});
    expect(fs.readFileSync(R('.htaccess'), 'utf8')).toBe('rules');

    await createFile('/fresh.txt', ftp, {});
    expect(fs.readFileSync(R('fresh.txt'), 'utf8')).toBe('');
  });

  test('servers without MFMT are tolerated', async () => {
    await ftp.put(fromString('x'), '/mfmt.txt');
    const fd = await ftp.open('/mfmt.txt', 'r');
    await expect(ftp.futimes(fd, 1600000000, 1600000000)).resolves.toBeUndefined();
  });

  test('a 5 MB file and an empty file survive a round trip', async () => {
    const big = 'x'.repeat(5 * 1024 * 1024);
    await ftp.put(fromString(big), '/big.bin');
    expect((await readAll(await ftp.get('/big.bin'))).length).toBe(big.length);

    fs.writeFileSync(R('empty.txt'), '');
    expect(await readAll(await ftp.get('/empty.txt'))).toBe('');
  });

  test('get() of a missing file rejects', async () => {
    // 550 on most servers; ftp-srv answers 551.
    await expect(ftp.get('/nope.txt')).rejects.toMatchObject({ code: expect.any(Number) });
  });

  test('20 concurrent operations on one connection', async () => {
    await ftp.ensureDir('/many');
    await Promise.all(
      Array.from({ length: 20 }, (_, i) => ftp.put(fromString('file ' + i), `/many/f${i}.txt`).then(() => ftp.list('/many')))
    );
    expect(fs.readdirSync(R('many'))).toHaveLength(20);
  });

  test('TransferTask upload and download', async () => {
    const local = tempDir('ftp-local');
    fs.writeFileSync(path.join(local, 'up.txt'), 'via transfer task');
    await ftp.ensureDir('/t');
    const run = (src, srcFs, target, targetFs, direction, option = {}) =>
      new TransferTask({ fsPath: src, fileSystem: srcFs }, { fsPath: target, fileSystem: targetFs }, {
        fileType: FileType.File,
        transferDirection: direction,
        transferOption: { atime: 0, mtime: 0, preserveTargetMode: false, fallbackMode: 0o644, ...option } as any,
      }).run();

    await run(path.join(local, 'up.txt'), localFs, '/t/up.txt', ftp, TransferDirection.LOCAL_TO_REMOTE, { useTempFile: true });
    expect(fs.readFileSync(R('t/up.txt'), 'utf8')).toBe('via transfer task');
    expect(fs.existsSync(R('t/up.txt.new'))).toBe(false);

    await run('/t/up.txt', ftp, path.join(local, 'down.txt'), localFs, TransferDirection.REMOTE_TO_LOCAL);
    expect(fs.readFileSync(path.join(local, 'down.txt'), 'utf8')).toBe('via transfer task');
  });
});

describe('FTP connection handling (ISSUES #5)', () => {
  let server: any;
  beforeEach(async () => {
    root = tempDir('ftp-root');
    server = await startServer(root);
  });
  afterEach(() => server.close());

  test('cancelling an upload rejects, closes the connection and later calls fail fast', async () => {
    const { ftp, disconnects } = await connect(server.port);
    const stalled = new Readable({ read() { /* never produces data */ } });
    const upload = ftp.put(stalled, '/cancelled.bin');
    setTimeout(() => stalled.destroy(new Error('Transfer Aborted')), 200);

    await expect(upload).rejects.toThrow('Transfer Aborted');
    expect(disconnects).toHaveLength(1);
    await expect(ftp.list('/')).rejects.toThrow();
  });

  test('the server going away during an upload rejects instead of hanging', async () => {
    const { ftp, disconnects } = await connect(server.port);
    const stalled = new Readable({ read() { /* stall */ } });
    stalled.push(Buffer.alloc(1024, 'y'));
    const upload = ftp.put(stalled, '/stuck.bin');
    setTimeout(() => server.close(), 200);

    await expect(upload).rejects.toThrow();
    expect(disconnects).toHaveLength(1);
  });
});

describe('FTPS', () => {
  test('explicit TLS (secure: true) protects the data connection too', async () => {
    root = tempDir('ftps-root');
    const server = await startServer(root, { tls: true });
    const commands: string[] = [];
    try {
      const { ftp } = await connect(server.port, {
        secure: true,
        secureOptions: { rejectUnauthorized: false },
        debug: (m: string) => commands.push(m.trim()),
      });
      await ftp.put(fromString('secret'), '/s.txt');
      expect(fs.readFileSync(R('s.txt'), 'utf8')).toBe('secret');
      expect((await ftp.list('/')).some(e => e.name === 's.txt')).toBe(true);
      expect(commands).toEqual(expect.arrayContaining(['> AUTH TLS', '> PROT P']));
      ftp.end();
    } finally {
      await server.close();
    }
  });
});
