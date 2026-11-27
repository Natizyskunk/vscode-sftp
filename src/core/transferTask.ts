import { Readable } from 'stream';
import * as fileOperations from './fileBaseOperations';
import { FileSystem, FileType } from './fs';
import { Task } from './scheduler';
import logger from '../logger';

let hasWarnedModifedTimePermission = false;

export enum TransferDirection {
  LOCAL_TO_REMOTE = 'local ➞ remote',
  REMOTE_TO_LOCAL = 'remote ➞ local',
}

interface FileHandle {
  fsPath: string;
  fileSystem: FileSystem;
}

export interface TransferOption {
  atime: number;
  mtime: number;
  mode?: number;
  filePerm?: number;
  dirPerm?: number;
  fallbackMode?: number;
  preserveTargetMode: boolean;
  useTempFile?: boolean;
  openSsh?: boolean;
}

export default class TransferTask implements Task {
  readonly fileType: FileType;
  private readonly _srcFsPath: string;
  private readonly _targetFsPath: string;
  private readonly _srcFs: FileSystem;
  private readonly _targetFs: FileSystem;
  private readonly _transferDirection: TransferDirection;
  private readonly _TransferOption: TransferOption;
  private _handle: Readable;
  private _cancelled: boolean;
  // private _fileStatus: FileStatus;

  constructor(
    src: FileHandle,
    target: FileHandle,
    option: {
      fileType: FileType;
      transferDirection: TransferDirection;
      transferOption: TransferOption;
    }
  ) {
    this._srcFsPath = src.fsPath;
    this._targetFsPath = target.fsPath;
    this._srcFs = src.fileSystem;
    this._targetFs = target.fileSystem;
    this._TransferOption = option.transferOption;
    this._transferDirection = option.transferDirection;
    this.fileType = option.fileType;
  }

  get localFsPath() {
    if (this._transferDirection === TransferDirection.REMOTE_TO_LOCAL) {
      return this._targetFsPath;
    } else {
      return this._srcFsPath;
    }
  }

  get srcFsPath() {
    return this._srcFsPath;
  }

  get targetFsPath() {
    return this._targetFsPath;
  }

  get transferType() {
    return this._transferDirection;
  }

  async run() {
    if (this._cancelled) {
      return;
    }
    const src = this._srcFsPath;
    const target = this._targetFsPath;
    const srcFs = this._srcFs;
    const targetFs = this._targetFs;
    switch (this.fileType) {
      case FileType.File:
        await this._transferFile();
        break;
      case FileType.SymbolicLink:
        await fileOperations.transferSymlink(
          src,
          target,
          srcFs,
          targetFs,
          this._TransferOption
        );
        break;
      default:
        logger.warn(`Unsupported file type (type = ${this.fileType}). File ${src}`);
    }
  }

  cancel() {
    if (this._cancelled) {
      return;
    }
    // Also mark tasks that haven't opened their source yet; they stop as soon as
    // they get to it (see _transferFile).
    this._cancelled = true;
    if (this._handle) {
      FileSystem.abortReadableStream(this._handle);
    }
  }

  isCancelled(): boolean {
    return this._cancelled;
  }

  private async _transferFile() {
    const src = this._srcFsPath;
    const target = this._targetFsPath;
    const srcFs = this._srcFs;
    const targetFs = this._targetFs;
    const {
      preserveTargetMode,
      useTempFile,
      openSsh,
      fallbackMode,
      atime,
      mtime,
      filePerm
    } = this._TransferOption;
    // Set the mode if it's specified in the config, otherwise get mode from server.
    let mode = filePerm ? parseInt(String(filePerm), 8) : this._TransferOption.mode;
    let targetFd; // Destination file
    let uploadFd; // Temp file or destination file when no temp file is used
    const uploadTarget = target + (useTempFile ? ".new" : "");

    // Open the source first. If it is missing or unreadable we must fail now, before the
    // target is opened with 'w', which truncates it.
    this._handle = await srcFs.get(src);
    if (this._cancelled) {
      // Cancelled while the source was opening: stop before touching the target.
      this._handle.destroy();
      return;
    }

    try {
      // Use mode first.
      // Then check preserveTargetMode and fallback to fallbackMode if fail to get mode of target
      if (mode === undefined && preserveTargetMode) {
        if (useTempFile) {
          [targetFd, uploadFd] = await Promise.all([
            targetFs.open(target, 'r')  // Get handle for reading the target mode
              .catch(() => null), // Return null if target file doesn't exist
            targetFs.open(uploadTarget, 'w')  // Get handle for the file upload
          ]);
        } else {
          targetFd = uploadFd = await targetFs.open(uploadTarget, 'w');
        }

        if (targetFd) {
          mode = await targetFs
            .fstat(targetFd)
            .then(stat => stat.mode)
            .catch(() => fallbackMode);

          if (useTempFile) {
            await targetFs.close(targetFd).catch(() => undefined);
          }
        } else {
          mode = fallbackMode;
        }
      } else {
        uploadFd = await targetFs.open(uploadTarget, 'w');
      }
    } catch (error) {
      // Don't leave the source open when the target can't be prepared.
      this._handle.destroy();
      throw error;
    }

    try {
      if (useTempFile) {
        logger.info("uploading temp file: " + uploadTarget);
      }
      await targetFs.put(this._handle, uploadTarget, {
        mode,
        fd: uploadFd,
        autoClose: false,
      });
      if (atime && mtime) {
        try {
          await targetFs.futimes(
            uploadFd,
            Math.floor(atime / 1000),
            Math.floor(mtime / 1000)
          );
        } catch (error) {
          if (!hasWarnedModifedTimePermission) {
            hasWarnedModifedTimePermission = true;
            logger.warn(
              `Can't set modified time to the file because ${error.message}`
            );
          }
        }
      }

      if (useTempFile) {
        if (mode === undefined) {
          await copyMode(targetFs, target, uploadTarget);
        }
        logger.info("moving from: " + uploadTarget + " to: " + target);
        if (openSsh) {
          await targetFs.renameAtomic(uploadTarget, target);
        } else {
          await replaceFile(targetFs, uploadTarget, target);
        }
      }
    } catch (error) {
      // The source may not have been read to the end; don't leave it open.
      if (!this._handle.destroyed) {
        this._handle.destroy();
      }
      if (useTempFile) {
        // Don't leave a half-written temp file behind.
        await targetFs.close(uploadFd).catch(() => undefined);
        uploadFd = undefined;
        await targetFs.unlink(uploadTarget).catch(() => undefined);
      }
      throw error;
    } finally {
      if (uploadFd !== undefined) {
        await targetFs.close(uploadFd);
      }
    }
  }
}

/**
 * Give `tempFile` the mode of `target`, so replacing the target with it doesn't
 * change its permissions (e.g. lose +x). Writing in place keeps the mode too.
 * 0o666 is what servers that don't report permissions get, so it's not copied.
 */
async function copyMode(fs: FileSystem, target: string, tempFile: string) {
  try {
    const { mode } = await fs.lstat(target);
    if (mode !== 0o666) {
      await fs.chmod(tempFile, mode);
    }
  } catch {
    // no target yet, or chmod isn't supported: keep the default mode
  }
}

/**
 * Replace `target` with `source` without ever losing the original. Try a plain
 * rename first (it replaces the target on most servers). If the target is in the
 * way, move it aside, rename, and only then delete the old file. If that fails,
 * the original is put back.
 */
export async function replaceFile(fs: FileSystem, source: string, target: string) {
  try {
    await fs.rename(source, target);
    return;
  } catch {
    // the target probably exists and the server doesn't overwrite on rename
  }

  const backup = `${target}.sftp-backup`;
  let movedAside = true;
  try {
    await fs.rename(target, backup);
  } catch {
    movedAside = false;
  }

  try {
    await fs.rename(source, target);
  } catch (error) {
    if (movedAside) {
      await fs.rename(backup, target).catch(() => undefined);
    }
    throw error;
  }

  if (movedAside) {
    await fs.unlink(backup).catch(err => logger.warn(`Couldn't remove ${backup}: ${err.message}`));
  }
}
