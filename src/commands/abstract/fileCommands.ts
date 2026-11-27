import { window, Uri } from 'vscode';
import { FileType, UResource } from '../../core';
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

/** Why `name` can't be used as a new file or folder name, or undefined if it can. */
export function validateEntryName(name: string): string | undefined {
  if (!name.trim()) {
    return 'Please enter a name.';
  }
  if (/[\\/]/.test(name)) {
    return 'The name cannot contain / or \\.';
  }
  return undefined;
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
      // With several folders selected, create it in the first one (like VS Code's own New File).
      const folder = Array.isArray(targets) ? targets[0] : targets;

      const name = await window.showInputBox({
        value: '',
        prompt: `Please input ${kind} name`,
        validateInput: validateEntryName,
      });
      if (name === undefined || validateEntryName(name)) {
        return;
      }

      return UResource.childUri(folder, name.trim());
    },

    handleFile,
  });
}
