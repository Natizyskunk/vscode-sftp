import * as fs from 'fs';
import { UResource } from '../core';
import app from '../app';
import { COMMAND_REVEAL_IN_REMOTE_EXPLORER } from '../constants';
import { checkFileCommand } from './abstract/createCommand';
import { uriFromExplorerContextOrEditorContext } from './shared';

export default checkFileCommand({
  id: COMMAND_REVEAL_IN_REMOTE_EXPLORER,
  getFileTarget: uriFromExplorerContextOrEditorContext,

  async handleFile({ target }) {
    if (!app.remoteExplorer) {
      throw new Error('The SFTP Remote Explorer is not available.');
    }
    const stat = await fs.promises.stat(target.localFsPath).catch(() => undefined);
    await app.remoteExplorer.reveal({
      resource: UResource.makeResource(target.remoteUri),
      isDirectory: !!stat && stat.isDirectory(),
    });
  },
});
