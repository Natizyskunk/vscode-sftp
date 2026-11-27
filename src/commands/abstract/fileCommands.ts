import { window, Uri } from 'vscode';
import { FileType } from '../../core';
import { showTextDocument } from '../../host';
import { downloadFile, downloadFolder, FileHandlerContext } from '../../fileHandlers';
import { checkFileCommand } from './createCommand';
import { uriFromExplorerContextOrEditorContext } from '../shared';

/**
 * "List" commands: pick a remote file or folder, download it, and open a file in
 * the editor.
 */
export function listCommand(
  id: string,
  getFileTarget: () => Promise<Uri | undefined>,
  option?: { ignore: null }
) {
  return checkFileCommand({
    id,
    getFileTarget,

    async handleFile(ctx) {
      const remotefs = await ctx.fileService.getRemoteFileSystem(ctx.config);
      const fileEntry = await remotefs.lstat(ctx.target.remoteFsPath);
      if (fileEntry.type !== FileType.Directory) {
        await downloadFile(ctx, option);
        try {
          await showTextDocument(ctx.target.localUri);
        } catch (error) {
          // ignore
        }
      } else {
        await downloadFolder(ctx, option);
      }
    },
  });
}

/** "Create File/Folder" commands: ask for a name and create it inside the selected folder. */
export function createRemoteEntryCommand(
  id: string,
  kind: 'file' | 'folder',
  handleFile: (ctx: FileHandlerContext) => Promise<void>
) {
  return checkFileCommand({
    id,
    async getFileTarget(item, items) {
      const targets = await uriFromExplorerContextOrEditorContext(item, items);
      if (!targets) {
        return;
      }

      const result = await window.showInputBox({
        value: '',
        prompt: `Please input ${kind} name`,
      });

      if (result !== undefined) {
        return Uri.parse(targets.toString() + '/' + result);
      }

      return undefined;
    },

    handleFile,
  });
}
