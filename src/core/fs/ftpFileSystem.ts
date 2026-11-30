import { Readable, Transform } from 'stream';
import type { FileInfo, FileType as FtpFileType, Client } from 'basic-ftp';
import logger from '../../logger';
import { FileEntry, FileType, FileStats, FileOption } from './fileSystem';
import RemoteFileSystem from './remoteFileSystem';
import { FTPClient } from '../remote-client';

interface FtpFileHandle {
  path: string;
  flags: string;
  mode?: number;
}

const DEFAULT_MODE = 0o666;
const LISTING_CACHE_TTL = 2000;

interface CachedListing {
  time: number;
  // Increases with every listing request, so "newer than" is well-defined even
  // for requests made in the same millisecond.
  generation: number;
  entries: Promise<FileEntry[]>;
}

const MONTHS = {
  jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6,
  jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12,
};

const RE_UNIX_DATE_TIME = /^(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{2})$/;
const RE_UNIX_DATE_YEAR = /^(\w{3})\s+(\d{1,2})\s+(\d{4})$/;
const RE_DOS_DATE = /^(\d{2})[-/](\d{2})[-/](\d{2,4})\s+(\d{2}):(\d{2})(?:\s?([AaPp])[Mm]?)?$/;

/**
 * Parse the modification time of a LIST entry. This mirrors how the previous `ftp`
 * library interpreted dates, so remote mtimes (and `remoteTimeOffsetInHours`)
 * keep working as before.
 */
export function parseListDate(raw: string): number {
  let match = RE_UNIX_DATE_TIME.exec(raw);
  if (match) {
    const month = MONTHS[match[1].toLowerCase()];
    if (month !== undefined) {
      const day = parseInt(match[2], 10);
      const hour = parseInt(match[3], 10);
      const minute = parseInt(match[4], 10);
      const year = new Date().getFullYear();
      // "MMM dd HH:mm" has no year: it is within the last six months (or slightly in the future).
      let date = new Date(year, month - 1, day, hour, minute);
      if (date.getTime() - Date.now() > 100800000) {
        date = new Date(year - 1, month - 1, day, hour, minute);
      }
      if (Date.now() - date.getTime() > 16070400000) {
        date = new Date(year + 1, month - 1, day, hour, minute);
      }
      return date.getTime();
    }
  }

  match = RE_UNIX_DATE_YEAR.exec(raw);
  if (match) {
    const month = MONTHS[match[1].toLowerCase()];
    if (month !== undefined) {
      // The previous library parsed "YYYY-MM-DD", which JavaScript treats as UTC midnight.
      return Date.UTC(parseInt(match[3], 10), month - 1, parseInt(match[2], 10));
    }
  }

  match = RE_DOS_DATE.exec(raw);
  if (match) {
    const month = parseInt(match[1], 10);
    const day = parseInt(match[2], 10);
    let year = parseInt(match[3], 10);
    let hour = parseInt(match[4], 10);
    const minute = parseInt(match[5], 10);
    if (year < 100) {
      year += year < 70 ? 2000 : 1900;
    }
    const meridiem = (match[6] || '').toLowerCase();
    if (meridiem === 'p' && hour < 12) {
      hour += 12;
    } else if (meridiem === 'a' && hour === 12) {
      hour = 0;
    }
    return new Date(year, month - 1, day, hour, minute).getTime();
  }

  const parsed = Date.parse(raw);
  return isNaN(parsed) ? 0 : parsed;
}

function toNumMode(info: FileInfo): number {
  // Some servers (e.g. Windows) don't report permissions.
  if (!info.permissions) return DEFAULT_MODE;

  const { user, group, world } = info.permissions;
  return (user << 6) | (group << 3) | world; // eslint-disable-line no-bitwise
}

function toFileType(type: FtpFileType): FileType {
  // Loaded here, not at the top, so basic-ftp isn't loaded at activation. By now a
  // connection exists, so it is loaded already.
  // eslint-disable-next-line @typescript-eslint/no-require-imports -- loaded lazily
  const { FileType: Ftp }: typeof import('basic-ftp') = require('basic-ftp');
  switch (type) {
    case Ftp.Directory:
      return FileType.Directory;
    case Ftp.File:
      return FileType.File;
    case Ftp.SymbolicLink:
      return FileType.SymbolicLink;
    default:
      return FileType.Unknown;
  }
}

function formatMFMTDate(date: Date): string {
  const pad = (n: number) => ('00' + n).slice(-2);
  return (
    date.getUTCFullYear() +
    pad(date.getUTCMonth() + 1) +
    pad(date.getUTCDate()) +
    pad(date.getUTCHours()) +
    pad(date.getUTCMinutes()) +
    pad(date.getUTCSeconds())
  );
}

export default class FTPFileSystem extends RemoteFileSystem {
  private _supportMFMT: boolean = true;

  // FTP has no stat command that works everywhere, so lstat() lists the parent
  // folder. Listings are cached briefly (and shared between concurrent calls), so
  // e.g. uploading many files into one folder doesn't send the same LIST again and
  // again. Every change made through this filesystem drops the affected folders.
  // list() itself always asks the server.
  private _listingCache: Map<string, CachedListing> = new Map();
  private _listingGeneration = 0;

  private get ftpClient(): FTPClient {
    return this.getClient() as FTPClient;
  }

  private run<T>(task: (client: Client) => Promise<T>): Promise<T> {
    return this.ftpClient.run(task);
  }

  toFileStat(info: FileInfo): FileStats {
    const mtime = this.toLocalTime(
      info.modifiedAt ? info.modifiedAt.getTime() : parseListDate(info.rawModifiedAt)
    );
    return {
      type: toFileType(info.type),
      mode: toNumMode(info), // Caution: windows will always get 0o666
      size: info.size,
      mtime,
      atime: mtime,
      target: info.link,
    };
  }

  toFileEntry(fullPath: string, info: FileInfo): FileEntry {
    return {
      fspath: fullPath,
      name: info.name,
      ...this.toFileStat(info),
    };
  }

  _createClient(option) {
    return new FTPClient(option);
  }

  /** A cached listing of `dir`, or a new one if none is cached that is newer than `newerThan`. */
  private cachedList(dir: string, newerThan = -1): CachedListing {
    const cached = this._listingCache.get(dir);
    if (cached && cached.generation > newerThan && Date.now() - cached.time < LISTING_CACHE_TTL) {
      return cached;
    }
    const listing: CachedListing = {
      time: Date.now(),
      generation: ++this._listingGeneration,
      entries: this.list(dir, false),
    };
    this._listingCache.set(dir, listing);
    // Don't keep a failed listing around.
    listing.entries.catch(() => {
      if (this._listingCache.get(dir) === listing) {
        this._listingCache.delete(dir);
      }
    });
    return listing;
  }

  /** Forget cached listings that `path` lives in or (for folders) contains. */
  private invalidate(...paths: string[]) {
    for (const path of paths) {
      this._listingCache.delete(this.pathResolver.dirname(path));
      const prefix = path.endsWith('/') ? path : path + '/';
      for (const dir of Array.from(this._listingCache.keys())) {
        if (dir === path || dir.startsWith(prefix)) {
          this._listingCache.delete(dir);
        }
      }
    }
  }

  /** Run a change on the server and drop the listings it affects. */
  private async change<T>(paths: string[], task: (client: Client) => Promise<T>): Promise<T> {
    this.invalidate(...paths);
    try {
      return await this.run(task);
    } finally {
      // Again afterwards, in case a listing was cached while the change ran.
      this.invalidate(...paths);
    }
  }

  async lstat(path: string): Promise<FileStats> {
    if (path === '/') {
      return {
        type: FileType.Directory,
        mode: DEFAULT_MODE,
        size: 0,
        mtime: 0,
        atime: 0,
      };
    }

    const parentPath = this.pathResolver.dirname(path);
    const nameIdentity = this.pathResolver.basename(path);
    const listing = this.cachedList(parentPath);
    let fileStat = (await listing.entries).find(ns => ns.name === nameIdentity);
    if (!fileStat) {
      // The cached listing may predate a file created by someone else; check
      // the server (once, shared with concurrent calls) before saying it doesn't exist.
      const fresh = this.cachedList(parentPath, listing.generation);
      fileStat = (await fresh.entries).find(ns => ns.name === nameIdentity);
    }

    if (!fileStat) {
      throw new Error('file not exist');
    }

    return fileStat;
  }

  async open(path: string, flags: string, mode?: number): Promise<FtpFileHandle> {
    // FTP has no file handles. For exclusive creation ('wx') check that the file
    // doesn't exist; SIZE also finds files a LIST may hide, like dotfiles.
    if (flags.includes('x')) {
      const exists = await this.run(client => client.size(path)).then(
        () => true,
        () => false
      );
      if (exists) {
        throw Object.assign(new Error(`${path} already exists`), { code: 'EEXIST' });
      }
    }
    return { path, flags, mode };
  }

  close(_fd: FtpFileHandle): Promise<void> {
    return Promise.resolve();
  }

  fstat(fd: FtpFileHandle): Promise<FileStats> {
    return this.lstat(fd.path);
  }

  futimes(fd: FtpFileHandle, _atime: number, mtime: number): Promise<void> {
    if (!this._supportMFMT) return Promise.resolve();

    const command = `MFMT ${formatMFMTDate(new Date(mtime * 1000))} ${fd.path}`;
    return this.change([fd.path], client => client.send(command)).then(
      () => undefined,
      _ => {
        logger.info('Don\'t Support MFMT');
        this._supportMFMT = false;
      }
    );
  }

  /**
   * Returns a stream with the file content. The promise resolves once the server has
   * started sending data (or the file turned out to be empty), and rejects if the
   * download could not be started, e.g. because the file doesn't exist.
   *
   * The connection is busy until the stream has been consumed.
   */
  get(path: string, _option?: FileOption): Promise<Readable> {
    return new Promise<Readable>((resolve, reject) => {
      let started = false;
      const start = () => {
        if (!started) {
          started = true;
          resolve(output);
        }
      };

      const output = new Transform({
        transform(chunk, _encoding, callback) {
          start();
          callback(undefined, chunk);
        },
      });
      // Errors are delivered to the consumer's own listeners; this only prevents an
      // uncaught 'error' event if one arrives before the consumer has attached them.
      output.on('error', () => undefined);

      this.run(client => client.downloadTo(output, path)).then(
        () => start(),
        err => {
          if (!started) {
            output.destroy();
            reject(err);
          } else {
            // Destroying an already destroyed stream is a no-op.
            output.destroy(err);
          }
        }
      );
    });
  }

  async chmod(path: string, mode: number): Promise<void> {
    const command = `SITE CHMOD ${mode.toString(8)} ${path}`;
    await this.change([path], client => client.send(command));
  }

  async put(input: Readable, path, _option?: FileOption): Promise<void> {
    // Remember an input error that happens while the upload waits in the queue.
    // Once the upload runs, basic-ftp closes the connection on input errors itself.
    let inputError: Error | undefined;
    input.once('error', err => {
      inputError = err;
    });

    try {
      await this.change([path], client => {
        if (inputError) {
          return Promise.reject(inputError);
        }
        return client.uploadFrom(input, path);
      });
    } catch (error) {
      throw inputError || error;
    }
  }

  readlink(path: string): Promise<string> {
    return this.lstat(path).then(stat => stat.target!);
  }

  symlink(_targetPath: string, path: string): Promise<void> {
    // FTP has no portable way to create symlinks.
    logger.warn(`Symbolic links can't be created over FTP; skipped ${path}`);
    return Promise.resolve();
  }

  async mkdir(dir: string): Promise<void> {
    await this.change([dir], client => client.send(`MKD ${dir}`));
  }

  async ensureDir(dir: string): Promise<void> {
    return await this._ensureDir(dir, true);
  }

  async _ensureDir(dir: string, checkExistFirst: boolean): Promise<void> {
    // check if exist first.
    // `ls` command can't make sure to return dotfiles, so this not work for dotfiles,
    // cause ftp don't return distinct error code for dir not exists and dir exists
    if (checkExistFirst) {
      let stat;
      try {
        stat = await this.lstat(dir);
      } catch {
        // ignore error
      }

      if (stat) {
        if (stat.type !== FileType.Directory) {
          logger.error(`${dir} (type = ${stat.type})is not a directory`);
          throw new Error(`${dir} is not a valid directory path`);
        }

        return;
      }
    }

    let err;
    try {
      await this.mkdir(dir);
      return;
    } catch (error) {
      // avoid nested code block
      err = error;
    }

    switch (err.code) {
      case 550: {
        // Hooray, exists!
        if (err.message.toLowerCase().indexOf('file exists') >= 0) {
          return;
        }

        const parentPath = this.pathResolver.dirname(dir);
        // We are trying to create the root dir, something must go wrong.
        if (parentPath === dir) {
          throw err;
        }

        // If goes here, we can assume the file doesn't exist
        await this._ensureDir(parentPath, false);
        await this.mkdir(dir);
        break;
      }

      // In the case of any other error, just see if there's a dir
      // there already.  If so, then hooray!  If not, then something
      // is borked.
      default:
        try {
          const stat = await this.lstat(dir);
          if (stat.type !== FileType.Directory) throw err;
        } catch {
          // if the stat fails, then that's super weird.
          // let the original error be the failure reason
          throw err;
        }
        break;
    }
  }

  async list(dir: string, updateCache = true): Promise<FileEntry[]> {
    const infos = await this.run(client => client.list(dir));

    const entries = infos
      .filter(item => item.name && item.name !== '.' && item.name !== '..')
      .map(item => this.toFileEntry(this.pathResolver.join(dir, item.name), item));

    // A fresh listing is just as good for the lstat() cache.
    if (updateCache) {
      this._listingCache.set(dir, {
        time: Date.now(),
        generation: ++this._listingGeneration,
        entries: Promise.resolve(entries),
      });
    }
    return entries;
  }

  async unlink(path: string): Promise<void> {
    await this.change([path], client => client.remove(path));
  }

  async rmdir(path: string, recursive: boolean): Promise<void> {
    if (recursive) {
      await this.change([path], client => client.removeDir(path));
    } else {
      await this.change([path], client => client.send(`RMD ${path}`));
    }
  }

  async rename(srcPath: string, destPath: string): Promise<void> {
    return await this.renameAtomic(srcPath, destPath);
  }

  async renameAtomic(srcPath: string, destPath: string): Promise<void> {
    await this.change([srcPath, destPath], client => client.rename(srcPath, destPath));
  }
}
