import {
  FileSystem,
  FileEntry,
  FileType,
  TransferTask,
  TransferOption as TransferTaskTransferOption,
  TransferDirection,
  fileOperations,
} from '../../core';
import { FileHandleOption } from '../option';
import logger from '../../logger';
import { getOpenTextDocuments } from '../../host';

interface InternalTransferOption extends FileHandleOption, TransferTaskTransferOption {}

type ExternalTransferOption<T extends InternalTransferOption> = Pick<
  T,
  Exclude<keyof T, 'mtime' | 'atime' | 'mode' | 'fallbackMode'>
>;

type TransferOption = ExternalTransferOption<InternalTransferOption>;
interface SyncOption extends TransferOption {
  // delete extraneous files from dest dirs
  delete?: boolean;

  // skip creating new files on dest
  skipCreate?: boolean;

  // skip updating files that exist on dest
  ignoreExisting?: boolean;

  // update the dest only if a newer version is on the src filesystem
  update?: boolean;

  // make newest file to be present in both locations.
  bothDirections?: boolean;
}

interface BaseTransferHandleConfig {
  srcFsPath: string;
  targetFsPath: string;
  dirPerm?: number,
  filePerm?: number,
  srcFs: FileSystem;
  targetFs: FileSystem;
  transferDirection: TransferDirection;
}

interface TransferHandleConfig<T> extends BaseTransferHandleConfig {
  transferOption: T;
}

function getAltDirection(direction: TransferDirection) {
  return direction === TransferDirection.LOCAL_TO_REMOTE
    ? TransferDirection.REMOTE_TO_LOCAL
    : TransferDirection.LOCAL_TO_REMOTE;
}

function isFileModified(a: FileEntry, b: FileEntry): boolean {
  // compare time at seconds
  return Math.floor(a.mtime / 1000) !== Math.floor(b.mtime / 1000) || a.size !== b.size;
}

function toHash<T, R = T>(items: T[], key: string, transform?: (a: T) => R): { [key: string]: R } {
  return items.reduce((hash, item) => {
    const transformedItem = transform ? transform(item) : item;
    hash[transformedItem[key]] = transformedItem;
    return hash;
  }, {});
}

/** chmod a remote folder to `dirPerm`. A failure (e.g. FTP without SITE CHMOD) is logged, not fatal. */
async function applyDirPerm(fs: FileSystem, dir: string, dirPerm: number | string) {
  logger.info('chmod remote directory as configured by dirPerm: ', dirPerm);
  try {
    await fs.chmod(dir, parseInt(String(dirPerm), 8));
  } catch (error) {
    logger.warn(`Couldn't apply dirPerm ${dirPerm} to ${dir}: ${error.message}`);
  }
}

async function transferFolder(
  config: TransferHandleConfig<TransferOption>,
  collect: (t: TransferTask) => void
) {
  const { srcFsPath, targetFsPath, srcFs, targetFs, transferOption } = config;

  if (transferOption.ignore && transferOption.ignore(srcFsPath)) {
    return;
  }

  // Need this to make sure file can correct transfer
  await targetFs.ensureDir(targetFsPath);

  // If dirPerm is configured, we chmod the remote directory after creation.
  if (config.transferOption.dirPerm) {
    await applyDirPerm(targetFs, targetFsPath, config.transferOption.dirPerm);
  }

  const fileEntries = await srcFs.list(srcFsPath);
  await Promise.all(
    fileEntries.map(file =>
      transferWithType(
        {
          ...config,
          transferOption: {
            ...config.transferOption,
            mtime: file.mtime,
            atime: file.atime,
          },
          srcFsPath: file.fspath,
          targetFsPath: targetFs.pathResolver.join(targetFsPath, file.name),
          ensureDirExist: false,
        },
        file.type,
        collect
      )
    )
  );

  logger.info('folder transferred.');
}

async function transferFile(
  config: TransferHandleConfig<InternalTransferOption>,
  fileType: FileType,
  collect: (t: TransferTask) => void
) {
  if (config.transferOption.ignore && config.transferOption.ignore(config.srcFsPath)) {
    return;
  }

  collect(
    new TransferTask(
      {
        fsPath: config.srcFsPath,
        fileSystem: config.srcFs,
      },
      {
        fsPath: config.targetFsPath,
        fileSystem: config.targetFs,
      },
      {
        fileType,
        transferDirection: config.transferDirection,
        transferOption: config.transferOption,
      }
    )
  );
}

async function transferWithType(
  config: TransferHandleConfig<InternalTransferOption> & {
    ensureDirExist: boolean;
  },
  fileType: FileType,
  collect: (t: TransferTask) => void
) {
  switch (fileType) {
    case FileType.Directory:
      await transferFolder(config, collect);
      break;
    case FileType.File:
    case FileType.SymbolicLink:
      if (config.ensureDirExist) {
        const { targetFs, targetFsPath } = config;
        await targetFs.ensureDir(targetFs.pathResolver.dirname(targetFsPath));
        // If dirPerm is configured, we chmod the remote directory after creation.
        if (config.transferOption.dirPerm) {
          await applyDirPerm(targetFs, targetFs.pathResolver.dirname(targetFsPath), config.transferOption.dirPerm);
        }
      }
      // <<< save before upload: start
      if (config.transferDirection === TransferDirection.LOCAL_TO_REMOTE) {
        const textDocuments = getOpenTextDocuments();
        const document = textDocuments.find(doc => doc.fileName === config.srcFsPath);
        if (document && !document.isClosed && document.isDirty) {
          await document.save();
          // Update mtime after file was saved
          const stat = await config.srcFs.lstat(config.srcFsPath);
          config.transferOption.mtime = stat.mtime;
          logger.info('save before upload.');
        }
      }
      // save before upload: end >>>
      transferFile(config, fileType, collect);
      break;
    default:
      logger.warn(`Unsupported file type (type = ${fileType}). File ${config.srcFsPath}`);
  }
}

async function removeFile(file: string, fs: FileSystem, fileType: FileType, option) {
  if (option.ignore && option.ignore(file)) {
    return;
  }

  switch (fileType) {
    case FileType.Directory:
      await fileOperations.removeDir(file, fs, option);
      logger.info('folder removed.');
      break;
    case FileType.File:
    case FileType.SymbolicLink:
      await fileOperations.removeFile(file, fs, option);
      logger.info('file removed.');
      break;
    default:
      break;
  }
}

async function _sync(
  config: TransferHandleConfig<SyncOption>,
  collect: (t: TransferTask) => void,
  deleted: FileEntry[]
) {

  const { srcFsPath, targetFsPath, srcFs, targetFs, transferOption, transferDirection } = config;
  if (transferOption.ignore && transferOption.ignore(srcFsPath)) {
    return;
  }

  const altDirection = getAltDirection(transferDirection);

  // With bothDirections, newer files on the target side are copied back. That transfer
  // must also swap the filesystems, not just the paths.
  const configFor = (reverse: boolean) =>
    reverse
      ? { ...config, srcFs: targetFs, targetFs: srcFs, transferDirection: altDirection }
      : config;
  // A copy back to local is a download: like sync2Local, it doesn't apply
  // filePerm/dirPerm and doesn't preserve the target mode.
  const optionFor = (reverse: boolean): SyncOption =>
    reverse && altDirection === TransferDirection.REMOTE_TO_LOCAL
      ? { ...transferOption, filePerm: undefined, dirPerm: undefined, preserveTargetMode: false }
      : transferOption;

  const syncFiles = (srcFileEntries: FileEntry[], desFileEntries: FileEntry[]) => {
    const srcFileTable = toHash(srcFileEntries, 'id', fileEntry => ({
      ...fileEntry,
      id: fileEntry.name,
    }));

    const desFileTable = toHash(desFileEntries, 'id', fileEntry => ({
      ...fileEntry,
      id: fileEntry.name,
    }));

    // `reverse` marks entries that go from target to source (only with bothDirections).
    const file2trans: [string, string, boolean, InternalTransferOption, FileType][] = [];
    const dir2trans: [string, string, boolean][] = [];
    const dir2sync: [string, string][] = [];

    const fileMissed: string[] = [];
    const dirMissed: string[] = [];

    Object.keys(srcFileTable).forEach(id => {
      const srcFile = srcFileTable[id];
      const desFile = desFileTable[id];
      delete desFileTable[id];

      // files exist on both side
      if (desFile) {
        const isDir = (entry: FileEntry) => entry.type === FileType.Directory;
        if (isDir(srcFile) !== isDir(desFile)) {
          // A file on one side and a folder on the other: there's no safe way to
          // replace one with the other automatically.
          logger.warn(
            `${srcFile.fspath} is a ${isDir(srcFile) ? 'folder' : 'file'} but ` +
              `${desFile.fspath} is a ${isDir(desFile) ? 'folder' : 'file'}; skipped.`
          );
          return;
        }

        let from: FileEntry = srcFile;
        let to: FileEntry = desFile;
        let reverse = false;
        switch (from.type) {
          case FileType.Directory:
            dir2sync.push([from.fspath, to.fspath]);
            break;
          case FileType.File:
          case FileType.SymbolicLink:
            // Existing folders are still walked; only existing files are skipped.
            if (transferOption.ignoreExisting) {
              return;
            }

            if (transferOption.bothDirections) {
              // from new to old
              if (desFile.mtime > srcFile.mtime) {
                from = desFile;
                to = srcFile;
                reverse = true;
              }
            }

            if (transferOption.update) {
              if (from.mtime <= to.mtime) {
                return;
              }
            }

            // only transfer changed files
            if (isFileModified(from, to)) {
              file2trans.push([
                from.fspath,
                to.fspath,
                reverse,
                {
                  ...optionFor(reverse),
                  mode: to.mode, // prefer target mode
                  mtime: from.mtime,
                  atime: from.atime,
                },
                from.type,
              ]);
            }
            break;
          default:
          // do not process
        }
        return;
      }

      // files exist only on src
      if (transferOption.skipCreate) {
        return;
      }

      const fspath = targetFs.pathResolver.join(targetFsPath, srcFile.name);
      switch (srcFile.type) {
        case FileType.Directory:
          dir2trans.push([srcFile.fspath, fspath, false]);
          break;
        case FileType.File:
        case FileType.SymbolicLink:
          file2trans.push([
            srcFile.fspath,
            fspath,
            false,
            {
              ...transferOption,
              fallbackMode: srcFile.mode,
              mtime: srcFile.mtime,
              atime: srcFile.atime,
            },
            srcFile.type,
          ]);
          break;
        default:
        // do not process
      }
    });

    // files exist only on target
    if (transferOption.bothDirections) {
      if (transferOption.skipCreate !== true) {
        Object.keys(desFileTable).forEach(id => {
          const file = desFileTable[id];
          const fspath = srcFs.pathResolver.join(srcFsPath, file.name);
          switch (file.type) {
            case FileType.Directory:
              dir2trans.push([file.fspath, fspath, true]);
              break;
            case FileType.File:
            case FileType.SymbolicLink:
              file2trans.push([
                file.fspath,
                fspath,
                true,
                {
                  ...optionFor(true),
                  fallbackMode: file.mode,
                  mtime: file.mtime,
                  atime: file.atime,
                },
                file.type,
              ]);
              break;
            default:
            // do not process
          }
        });
      }
    } else if (transferOption.delete) {
      Object.keys(desFileTable).forEach(id => {
        const file = desFileTable[id];
        if (transferOption.ignore && transferOption.ignore(file.fspath)) {
          return;
        }
        deleted.push(file);
        switch (file.type) {
          case FileType.Directory:
            dirMissed.push(file.fspath);
            break;
          case FileType.File:
          case FileType.SymbolicLink:
            fileMissed.push(file.fspath);
            break;
          default:
          // do not process
        }
      });
    }

    const removePromise = [
      ...fileMissed.map(file => removeFile(file, targetFs, FileType.File, transferOption)),
      ...dirMissed.map(file => removeFile(file, targetFs, FileType.Directory, transferOption)),
    ];

    // Symlinks keep their type, so they are recreated as links rather than copied.
    const transFilePromise = file2trans.map(([src, target, reverse, option, fileType]) =>
      transferFile(
        {
          ...configFor(reverse),
          transferOption: option,
          srcFsPath: src,
          targetFsPath: target,
        },
        fileType,
        collect
      )
    );

    const transDirPromise = dir2trans.map(([src, target, reverse]) =>
      transferFolder(
        {
          ...configFor(reverse),
          transferOption: optionFor(reverse),
          srcFsPath: src,
          targetFsPath: target,
        },
        collect
      )
    );

    const syncPromise = dir2sync.map(([src, target]) =>
      _sync(
        {
          ...config,
          srcFsPath: src,
          targetFsPath: target,
        },
        collect,
        deleted
      )
    );

    return Promise.all([...removePromise, ...transFilePromise, ...transDirPromise, ...syncPromise]);
  };

  // create dir here so we don't have to ensure it for children files.
  await targetFs.ensureDir(targetFsPath);

  const files = await Promise.all([
    // If the source can't be listed (missing folder, permissions, lost connection),
    // stop here. Treating it as empty would make `delete` remove everything on the target.
    srcFs.list(srcFsPath).catch(err => {
      throw new Error(`Can't list ${srcFsPath}, so this folder was not synced (nothing was deleted): ${err.message}`);
    }),
    // The target was just created by ensureDir, so a failure here means it is empty
    // (some FTP servers answer LIST on an empty folder with an error). That can only
    // lead to transfers, never to deletions.
    targetFs.list(targetFsPath).catch(err => []),
  ]);
  await syncFiles(...files);
}

export { TransferOption, SyncOption, TransferDirection };

export async function transfer(
  config: TransferHandleConfig<TransferOption>,
  collect: (t: TransferTask) => void
) {
  const stat = await config.srcFs.lstat(config.srcFsPath);
  const transferOption = {
    ...config.transferOption,
    fallbackMode: stat.mode,
    mtime: stat.mtime,
    atime: stat.atime,
    filePerm: config?.filePerm,
    dirPerm: config?.dirPerm
  };
  await transferWithType({ ...config, transferOption, ensureDirExist: true }, stat.type, collect);
}

export async function sync(
  config: TransferHandleConfig<SyncOption>,
  collect: (t: TransferTask) => void
): Promise<FileEntry[]> {
  const deleted: FileEntry[] = [];
  await _sync(config, collect, deleted);
  return deleted;
}
