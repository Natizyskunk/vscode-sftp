// Limits how many file handles an SFTP session keeps open on the server at once
// (the `limitOpenFilesOnRemote` option). Further open/opendir calls wait in a queue
// until a handle is closed.

export const DEFAULT_FD_LIMIT = 222;
export const MIN_FD_LIMIT = 127;

type Callback = (...args: any[]) => void;

function takeCallback(args: any[]): Callback | undefined {
  return typeof args[args.length - 1] === 'function' ? args.pop() : undefined;
}

interface SftpLike {
  open: (...args: any[]) => any;
  opendir: (...args: any[]) => any;
  close: (...args: any[]) => any;
}

export function resolveFdLimit(option: boolean | number | undefined): number | undefined {
  if (!option) {
    return undefined;
  }
  return option === true ? DEFAULT_FD_LIMIT : Math.max(MIN_FD_LIMIT, option);
}

/**
 * Wraps `open`, `opendir` and `close` on this SFTP session object. ssh2's read and
 * write streams call these methods on the same object, so they are covered too.
 */
export function limitFileDescriptors(sftp: SftpLike, limit: number) {
  let used = 0;
  const queue: Array<() => void> = [];

  const release = () => {
    used = Math.max(0, used - 1);
    const next = queue.shift();
    if (next) {
      next();
    }
  };

  const wrapAcquire = (original: (...args: any[]) => any) =>
    function acquire(this: any, ...args: any[]) {
      const cb = takeCallback(args);
      const start = () => {
        used += 1;
        original.call(this, ...args, (err: any, ...rest: any[]) => {
          // A failed open doesn't hold a handle on the server.
          if (err) {
            release();
          }
          if (cb) {
            cb(err, ...rest);
          }
        });
      };

      if (used < limit) {
        start();
      } else {
        queue.push(start);
      }
    };

  const originalClose = sftp.close;
  sftp.open = wrapAcquire(sftp.open);
  sftp.opendir = wrapAcquire(sftp.opendir);
  sftp.close = function close(this: any, ...args: any[]) {
    const cb = takeCallback(args);
    return originalClose.call(this, ...args, (...result: any[]) => {
      release();
      if (cb) {
        cb(...result);
      }
    });
  };
}
