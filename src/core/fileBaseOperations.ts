import { FileSystem, FileType } from './fs';
import { window } from 'vscode';
import { Readable } from 'stream';
import logger from '../logger';

interface FileOption {
  mode?: number;
}

export async function transferFile(
  src: string,
  des: string,
  srcFs: FileSystem,
  desFs: FileSystem,
  option?: FileOption
): Promise<void> {
  const inputStream = await srcFs.get(src, option);
  await desFs.put(inputStream, des, option);
}

export async function transferSymlink(
  src: string,
  des: string,
  srcFs: FileSystem,
  desFs: FileSystem,
  option: FileOption
): Promise<void> {
  const targetPath = await srcFs.readlink(src);
  try {
    await desFs.symlink(targetPath, des);
  } catch (err) {
    // Something is in the way. An existing link is updated if it points elsewhere;
    // anything else is a real error (SFTP reports both as the generic code 4).
    let existing;
    try {
      existing = await desFs.lstat(des);
    } catch {
      throw err;
    }
    if (existing.type !== FileType.SymbolicLink) {
      throw err;
    }
    if ((await desFs.readlink(des)) === targetPath) {
      return;
    }
    await desFs.unlink(des);
    await desFs.symlink(targetPath, des);
  }
}

export function removeFile(path: string, fs: FileSystem, option): Promise<void> {
  return fs.unlink(path);
}

export function removeDir(path: string, fs: FileSystem, option): Promise<void> {
  return fs.rmdir(path, true);
}

export function rename(srcPath: string, destPath: string, fs: FileSystem): Promise<void> {
  return fs.rename(srcPath, destPath);
}

export function createDir(path: string, fs: FileSystem, option): Promise<void> {
  return fs.mkdir(path);
}

export async function createFile(path: string, fs: FileSystem, option): Promise<void> {
  // 'wx' creates the file only if it doesn't exist, so an existing file is never
  // overwritten, even one a listing doesn't show (e.g. dotfiles over FTP).
  let targetFd;
  try {
    targetFd = await fs.open(path, 'wx');
  } catch (error) {
    let exists = error.code === 'EEXIST';
    if (!exists) {
      // SFTP reports "exists" as a generic failure, so check.
      exists = await fs.lstat(path).then(
        () => true,
        () => false
      );
    }
    if (exists) {
      logger.warn(`Can't create file because it already exists`);
      window.showErrorMessage(`Can't create file because it already exists`);
      return;
    }
    throw error;
  }

  const s = new Readable();
  s._read = () => { };
  s.push(null);
  return fs.put(s, path, { fd: targetFd });
}
