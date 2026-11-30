import * as fs from 'fs';
import { promisify } from 'util';
import FileSystem, { FileEntry, FileStats, FileOption } from './fileSystem';

export default class LocalFileSystem extends FileSystem {
  constructor(pathResolver: any) {
    super(pathResolver);
  }

  toFileStat(stat: fs.Stats): FileStats {
    return {
      type: FileSystem.getFileTypeCharacter(stat),
      size: stat.size,
      mode: stat.mode & parseInt('777', 8), // eslint-disable-line no-bitwise
      mtime: stat.mtime.getTime(),
      atime: stat.atime.getTime(),
    };
  }

  lstat(path: string): Promise<FileStats> {
    return promisify(fs.lstat)(path).then(stat => this.toFileStat(stat));
  }

  readFile(path, option?): Promise<string | Buffer> {
    return promisify(fs.readFile)(path, option);
  }

  open(path: string, flags: string, mode?: number): Promise<number> {
    return promisify(fs.open)(path, flags, mode);
  }

  close(fd: number): Promise<void> {
    return promisify(fs.close)(fd);
  }

  fstat(fd: number): Promise<FileStats> {
    return promisify(fs.fstat)(fd).then(stat => this.toFileStat(stat));
  }

  futimes(fd: number, atime: number, mtime: number): Promise<void> {
    return promisify(fs.futimes)(fd, atime, mtime);
  }

  async get(path, option?): Promise<fs.ReadStream> {
    const stream = fs.createReadStream(path, option);
    // Keep a listener so an early read error can't crash the extension host
    // before the consumer has attached its own.
    stream.once('error', () => undefined);
    // With a given fd the stream is already open and emits no 'open' event.
    return option && option.fd !== undefined ? stream : FileSystem.waitForOpen(stream);
  }

  async chmod(path: string, mode: number): Promise<void> {
    return promisify(fs.chmod)(path, mode);
  }

  put(input: fs.ReadStream, path, option?: FileOption): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      if (option && option.fd && typeof option.fd !== 'number') {
        return reject(new Error('fd is not a number'));
      }

      const writer = fs.createWriteStream(path, option as any);
      writer
        .once('error', err => {
          // Stop reading the source; it would stay open otherwise.
          input.unpipe(writer);
          input.destroy();
          reject(err);
        })
        .once('finish', resolve);

      input.once('error', err => {
        reject(err);
        writer.end();
      });
      input.pipe(writer);
    });
  }

  readlink(path: string): Promise<string> {
    return promisify(fs.readlink)(path);
  }

  symlink(targetPath: string, path: string): Promise<void> {
    return promisify(fs.symlink)(targetPath, path);
  }

  mkdir(dir: string): Promise<void> {
    return promisify(fs.mkdir)(dir);
  }

  ensureDir(dir: string): Promise<void> {
    return promisify(fs.mkdir)(dir, { recursive: true }).then(() => undefined);
  }

  toFileEntry(fullPath: string, stat: FileStats): FileEntry {
    return {
      fspath: fullPath,
      name: this.pathResolver.basename(fullPath),
      ...stat,
    };
  }

  list(dir: string): Promise<FileEntry[]> {
    return promisify(fs.readdir)(dir).then(files =>
      Promise.all(
        files.map(file => {
          const fspath = this.pathResolver.join(dir, file);
          return this.lstat(fspath).then(stat => this.toFileEntry(fspath, stat));
        })
      )
    );
  }

  unlink(path: string): Promise<void> {
    return promisify(fs.unlink)(path);
  }

  rmdir(path: string, recursive: boolean): Promise<void> {
    if (recursive) {
      // Like `rm -rf`: no error if it doesn't exist. fs.rm needs Node 14.14 (we need 14.16).
      return fs.promises.rm(path, { recursive: true, force: true });
    }

    return promisify(fs.rmdir)(path);
  }

  rename(srcPath: string, destPath: string): Promise<void> {
    return promisify(fs.rename)(srcPath, destPath);
  }

  renameAtomic(srcPath: string, destPath: string): Promise<void> {
    return promisify(fs.rename)(srcPath, destPath);
  }
}
