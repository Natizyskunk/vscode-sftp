import { SFTP } from 'ssh2/lib/protocol/SFTP';
import { limitFileDescriptors, resolveFdLimit } from '../fdLimiter';

/** A fake SFTP session: open/opendir answer asynchronously, close releases. */
function fakeSftp({ failOpen = false } = {}) {
  const sftp = {
    server: false,
    opened: 0,
    maxOpen: 0,
    open(_path: string, _flags: any, ...rest: any[]) {
      const cb = rest.pop();
      setImmediate(() => {
        if (failOpen) {
          return cb(new Error('No such file'));
        }
        sftp.opened += 1;
        sftp.maxOpen = Math.max(sftp.maxOpen, sftp.opened);
        cb(null, Buffer.from('handle'));
      });
    },
    opendir(_path: string, cb: any) {
      sftp.open(_path, 'r', cb);
    },
    close(_handle: Buffer, cb: any) {
      setImmediate(() => {
        sftp.opened -= 1;
        cb();
      });
    },
    // EOF right away, so read streams end immediately.
    read(_handle: Buffer, _buf: Buffer, _off: number, _len: number, _pos: number, cb: any) {
      setImmediate(() => cb(null, 0));
    },
  };
  return sftp;
}

const openAsync = (sftp: any, path: string) =>
  new Promise<any>((resolve, reject) => sftp.open(path, 'r', (err, handle) => (err ? reject(err) : resolve(handle))));
const closeAsync = (sftp: any, handle: any) => new Promise<void>(resolve => sftp.close(handle, () => resolve()));
const tick = () => new Promise(resolve => setImmediate(resolve));

describe('limitOpenFilesOnRemote', () => {
  test('resolves the configured limit', () => {
    expect(resolveFdLimit(undefined)).toBeUndefined();
    expect(resolveFdLimit(false)).toBeUndefined();
    expect(resolveFdLimit(true)).toBe(222);
    expect(resolveFdLimit(500)).toBe(500);
    expect(resolveFdLimit(10)).toBe(127);
  });

  test('never has more handles open than the limit, and serves waiting calls in order', async () => {
    const sftp = fakeSftp();
    limitFileDescriptors(sftp, 2);

    const order: string[] = [];
    const opens = ['a', 'b', 'c', 'd'].map(name => openAsync(sftp, name).then(h => (order.push(name), h)));

    await Promise.all(opens.slice(0, 2));
    await tick();
    expect(order).toEqual(['a', 'b']);

    await closeAsync(sftp, await opens[0]);
    await opens[2];
    await closeAsync(sftp, await opens[1]);
    await opens[3];

    expect(order).toEqual(['a', 'b', 'c', 'd']);
    expect(sftp.maxOpen).toBe(2);
  });

  test('a failed open does not use up a slot', async () => {
    const sftp = fakeSftp({ failOpen: true });
    limitFileDescriptors(sftp, 1);

    await expect(openAsync(sftp, 'x')).rejects.toThrow('No such file');
    // If the failed open had kept its slot, this would wait forever.
    await expect(openAsync(sftp, 'y')).rejects.toThrow('No such file');
  });

  test("ssh2's own read streams go through the limit", async () => {
    const sftp = fakeSftp();
    limitFileDescriptors(sftp, 1);

    const readAll = (path: string) =>
      new Promise<void>((resolve, reject) => {
        const stream = SFTP.prototype.createReadStream.call(sftp, path, {});
        stream.on('error', reject);
        stream.on('close', resolve);
        stream.resume();
      });

    await Promise.all([readAll('a'), readAll('b'), readAll('c')]);
    expect(sftp.maxOpen).toBe(1);
    expect(sftp.opened).toBe(0);
  });
});
