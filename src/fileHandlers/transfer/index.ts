import { refreshRemoteExplorer } from '../shared';
import createFileHandler, { FileHandlerContext } from '../createFileHandler';
import { transfer, sync, TransferOption, SyncOption, TransferDirection } from './transfer';
import { ServiceConfig } from '../../core';

function createTransferHandle(direction: TransferDirection) {
  return async function handle(this: FileHandlerContext, option) {
    const remoteFs = await this.fileService.getRemoteFileSystem(this.config);
    const localFs = this.fileService.getLocalFileSystem();
    const { localFsPath, remoteFsPath } = this.target;
    const scheduler = this.fileService.createTransferScheduler(this.config.concurrency);
    let transferConfig;

    if (direction === TransferDirection.REMOTE_TO_LOCAL) {
      transferConfig = {
        srcFsPath: remoteFsPath,
        srcFs: remoteFs,
        targetFsPath: localFsPath,
        targetFs: localFs,
        transferOption: option,
        transferDirection: TransferDirection.REMOTE_TO_LOCAL,
      };
    } else {
      transferConfig = {
        srcFsPath: localFsPath,
        srcFs: localFs,
        targetFsPath: remoteFsPath,
        targetFs: remoteFs,
        transferOption: option,
        filePerm: this.config.filePerm,
        dirPerm: this.config.dirPerm,
        transferDirection: TransferDirection.LOCAL_TO_REMOTE,
      };
    }
    // todo: abort at here. we should stop collect task
    await transfer(transferConfig, t => scheduler.add(t));
    await scheduler.run();
  };
}

function createSyncHandle(direction: TransferDirection) {
  return async function handle(this: FileHandlerContext, option: SyncOption) {
    const remoteFs = await this.fileService.getRemoteFileSystem(this.config);
    const localFs = this.fileService.getLocalFileSystem();
    const { localFsPath, remoteFsPath } = this.target;
    const scheduler = this.fileService.createTransferScheduler(this.config.concurrency);
    const toRemote = direction === TransferDirection.LOCAL_TO_REMOTE;

    if (toRemote) {
      // Attach filePerm and dirPerm to transferOption
      option.filePerm = this.config.filePerm;
      option.dirPerm = this.config.dirPerm;
    }

    await sync(
      {
        srcFsPath: toRemote ? localFsPath : remoteFsPath,
        srcFs: toRemote ? localFs : remoteFs,
        targetFsPath: toRemote ? remoteFsPath : localFsPath,
        targetFs: toRemote ? remoteFs : localFs,
        transferOption: option,
        transferDirection: direction,
      },
      t => scheduler.add(t)
    );
    await scheduler.run();
  };
}

const uploadHandle = createTransferHandle(TransferDirection.LOCAL_TO_REMOTE);
const downloadHandle = createTransferHandle(TransferDirection.REMOTE_TO_LOCAL);

// The three upload commands decide preserveTargetMode slightly differently;
// these rules are kept exactly as they were.
function uploadOption(config: ServiceConfig, preserveTargetMode: boolean) {
  return {
    preserveTargetMode,
    useTempFile: config.useTempFile,
    openSsh: config.openSsh,
    ignore: config.ignore,
  };
}

function downloadOption(config: ServiceConfig) {
  return {
    preserveTargetMode: false,
    ignore: config.ignore,
  };
}

function syncOption(config: ServiceConfig) {
  const option = config.syncOption || {};
  return {
    delete: option.delete,
    skipCreate: option.skipCreate,
    ignoreExisting: option.ignoreExisting,
    update: option.update,
  };
}

export const sync2Remote = createFileHandler<SyncOption>({
  name: 'sync local ➞ remote',
  handle: createSyncHandle(TransferDirection.LOCAL_TO_REMOTE),
  transformOption() {
    const config = this.config;
    return {
      ...uploadOption(config, config.protocol === 'sftp' && !config.filePerm && !config.dirPerm),
      ...syncOption(config),
    };
  },
  afterHandle() {
    refreshRemoteExplorer(this.target, true);
  },
});

export const sync2Local = createFileHandler<SyncOption>({
  name: 'sync remote ➞ local',
  handle: createSyncHandle(TransferDirection.REMOTE_TO_LOCAL),
  transformOption() {
    return {
      ...downloadOption(this.config),
      ...syncOption(this.config),
    };
  },
});

export const upload = createFileHandler<TransferOption>({
  name: 'upload',
  handle: uploadHandle,
  transformOption() {
    const config = this.config;
    return uploadOption(config, config.protocol === 'sftp' && !config.filePerm && !config.dirPerm);
  },
  afterHandle() {
    refreshRemoteExplorer(this.target, this.fileService);
  },
});

export const uploadFile = createFileHandler<TransferOption>({
  name: 'upload file',
  handle: uploadHandle,
  transformOption() {
    const config = this.config;
    return uploadOption(config, config.protocol === 'sftp' && !config.filePerm);
  },
  afterHandle() {
    refreshRemoteExplorer(this.target, false);
  },
});

export const uploadFolder = createFileHandler<TransferOption>({
  name: 'upload folder',
  handle: uploadHandle,
  transformOption() {
    const config = this.config;
    return uploadOption(config, config.protocol === 'sftp' && !config.dirPerm);
  },
  afterHandle() {
    refreshRemoteExplorer(this.target, true);
  },
});

export const download = createFileHandler<TransferOption>({
  name: 'download',
  handle: downloadHandle,
  transformOption() {
    return downloadOption(this.config);
  },
});

export const downloadFile = createFileHandler<TransferOption>({
  name: 'download file',
  handle: downloadHandle,
  transformOption() {
    return downloadOption(this.config);
  },
});

export const downloadFolder = createFileHandler<TransferOption>({
  name: 'download folder',
  handle: downloadHandle,
  transformOption() {
    return downloadOption(this.config);
  },
});
