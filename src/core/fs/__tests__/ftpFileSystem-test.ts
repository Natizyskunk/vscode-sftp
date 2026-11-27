import { Readable } from 'stream';
import { FileType as FtpFileType } from 'basic-ftp';
import upath from '../../upath';
import FTPFileSystem from '../ftpFileSystem';

/** An in-memory stand-in for basic-ftp's Client that counts LIST requests. */
function fakeServer(files: string[]) {
  const server = {
    files: new Set(files),
    listCalls: 0,
    client: {
      async list(dir: string) {
        server.listCalls += 1;
        const prefix = dir === '/' ? '/' : dir + '/';
        return Array.from(server.files)
          .filter(f => f.startsWith(prefix) && !f.slice(prefix.length).includes('/'))
          .map(f => ({ name: f.slice(prefix.length), type: FtpFileType.File, size: 1, rawModifiedAt: 'Jan 1 2020' }));
      },
      async uploadFrom(_input: Readable, path: string) {
        server.files.add(path);
      },
      async remove(path: string) {
        server.files.delete(path);
      },
      async rename(from: string, to: string) {
        server.files.delete(from);
        server.files.add(to);
      },
    },
  };
  return server;
}

function ftpFs(server: ReturnType<typeof fakeServer>) {
  const client: any = { run: (task: (c: any) => Promise<any>) => task(server.client), onDisconnected() {} };
  return new FTPFileSystem(upath, { client });
}

describe('FTP lstat listing cache (I10)', () => {
  test('many lstat() calls in one folder share a single LIST', async () => {
    const server = fakeServer(Array.from({ length: 10 }, (_, i) => `/dir/f${i}`));
    const fs = ftpFs(server);

    const stats = await Promise.all(Array.from({ length: 10 }, (_, i) => fs.lstat(`/dir/f${i}`)));
    expect(stats.every(s => s.size === 1)).toBe(true);
    expect(server.listCalls).toBe(1);
  });

  test('changes made through the filesystem are visible right away', async () => {
    const server = fakeServer(['/dir/a']);
    const fs = ftpFs(server);
    await fs.lstat('/dir/a');

    await fs.put(Readable.from(['x']), '/dir/new');
    await expect(fs.lstat('/dir/new')).resolves.toMatchObject({ size: 1 });

    await fs.rename('/dir/a', '/dir/b');
    await expect(fs.lstat('/dir/b')).resolves.toBeDefined();
    await expect(fs.lstat('/dir/a')).rejects.toThrow('file not exist');

    await fs.unlink('/dir/b');
    await expect(fs.lstat('/dir/b')).rejects.toThrow('file not exist');
  });

  test('a file created by someone else is found, with one extra LIST shared by all callers', async () => {
    const server = fakeServer(['/dir/a']);
    const fs = ftpFs(server);
    await fs.lstat('/dir/a');
    expect(server.listCalls).toBe(1);

    // Created on the server behind our back, while the listing is still cached.
    server.files.add('/dir/external');
    const stats = await Promise.all([1, 2, 3].map(() => fs.lstat('/dir/external')));
    expect(stats).toHaveLength(3);
    expect(server.listCalls).toBe(2);
  });
});
