import { refreshRemoteExplorer } from './shared';
import { fileOperations, FileSystem } from '../core';
import createFileHandler from './createFileHandler';
import { FileHandleOption } from './option';

function createRemoteEntryHandler(
  name: string,
  create: (path: string, fs: FileSystem, option: object) => Promise<void>
) {
  return createFileHandler<FileHandleOption>({
    name,
    async handle() {
      const remoteFs = await this.fileService.getRemoteFileSystem(this.config);
      await create(this.target.remoteFsPath, remoteFs, {});
    },
    transformOption() {
      return {
        ignore: this.config.ignore,
      };
    },
    afterHandle() {
      refreshRemoteExplorer(this.target, false);
    },
  });
}

export const createRemoteFile = createRemoteEntryHandler('createRemoteFile', fileOperations.createFile);
export const createRemoteFolder = createRemoteEntryHandler('createRemoteFolder', fileOperations.createDir);
